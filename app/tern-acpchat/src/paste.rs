//! Pastes the composer can't take natively: images and copied files, read
//! through kitty's OSC 5522 paste events (omp's `enhanced-paste.ts`).
//!
//! # Wiring
//!
//! Once the chat's surface is open, the app writes [`Paste::start`]'s bytes
//! with `Session::write_raw`: `CSI ? 5522 h` turns on paste events. From then
//! on Tern no longer types a paste into the pane (not even as a bracketed
//! paste) unless it lands natively in the focused `editor` (plain clipboard
//! text does). Everything else — a screenshot, copied files, a paste while
//! the editor isn't focused — is announced as OSC 5522 packets: `status=OK`,
//! one `DATA` with `mime=.` listing the MIME types (`text/plain`,
//! `image/png`, `text/uri-list`), `DONE`, each a one-time password attached.
//! They arrive as `Input::Clipboard(payload)`; every one goes to
//! [`Paste::feed`], whose [`PasteStep::Write`] answers go back through
//! `write_raw` (the read request for the chosen type), and whose
//! [`PasteStep::Image`] / [`PasteStep::Text`] are the pasted content. Before
//! quitting, the app writes [`Paste::stop`]'s bytes (`CSI ? 5522 l`).

use std::fmt::Write as _;

use stencil_encoding::base64::{self, Engine as _, STANDARD};
use stencil_filetype::{
	FileType,
	clipboard::{chat_offer, sniff_picture},
};

use crate::composer::Attachment;

/// The `mime` of kitty's type listing.
const LISTING: &str = ".";
/// `name=` of a read answering a paste event: base64 "Paste event".
const EVENT_NAME: &str = "UGFzdGUgZXZlbnQ=";

/// What feeding a packet asks the app to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasteStep {
	/// Write these bytes to the terminal (`Session::write_raw`).
	Write(Vec<u8>),
	/// A pasted image: attach it to the composer.
	Image(Attachment),
	/// Pasted text (newlines normalized to `\n`): insert it at the caret.
	Text(String),
}

/// Where a paste is.
#[derive(Debug, Default)]
enum State {
	/// No paste in progress.
	#[default]
	Idle,
	/// Collecting the MIME types a paste offers.
	Listing {
		mimes:   Vec<String>,
		/// The types came in one `mime=.` packet (kitty's form), so the read
		/// names its type in the payload.
		dot:     bool,
		/// The one-time password, base64 as received.
		pw:      Option<String>,
		/// The paste came from the primary selection.
		primary: bool,
	},
	/// Reading the chosen type.
	Reading { key: String, kind: FileType, data: Vec<u8>, pending: Vec<u8> },
}

/// The OSC 5522 paste-event state machine.
#[derive(Debug, Default)]
pub struct Paste {
	state: State,
}

impl Paste {
	/// A paste reader with nothing in progress.
	pub fn new() -> Self {
		Self::default()
	}

	/// The bytes that turn paste events on (`CSI ? 5522 h`); write them once
	/// the surface is open.
	pub fn start(&mut self) -> Vec<u8> {
		self.state = State::Idle;
		b"\x1b[?5522h".to_vec()
	}

	/// The bytes that turn paste events off (`CSI ? 5522 l`), for quitting.
	pub fn stop(&mut self) -> Vec<u8> {
		self.state = State::Idle;
		b"\x1b[?5522l".to_vec()
	}

	/// Handles one OSC 5522 packet (`Input::Clipboard`: the bytes after
	/// `5522;`).
	pub fn feed(&mut self, payload: &[u8]) -> Vec<PasteStep> {
		let (head, body) = match payload.iter().position(|&b| b == b';') {
			Some(at) => (&payload[..at], &payload[at + 1..]),
			None => (payload, &[][..]),
		};
		let head = String::from_utf8_lossy(head);
		let field = |key: &str| {
			head
				.split(':')
				.filter_map(|part| part.split_once('='))
				.find_map(|(k, v)| (k == key).then_some(v))
		};
		if field("type") != Some("read") {
			return Vec::new();
		}
		match field("status") {
			Some("OK") => {
				if !matches!(self.state, State::Reading { .. }) {
					self.state = State::Listing {
						mimes:   Vec::new(),
						dot:     false,
						pw:      field("pw").map(str::to_owned),
						primary: field("loc") == Some("primary"),
					};
				}
				Vec::new()
			},
			Some("DATA") => {
				if let Some(mime) = field("mime").and_then(decode_text) {
					self.data(&mime, body);
				}
				Vec::new()
			},
			Some("DONE") => self.done(),
			Some(status) => {
				tracing::warn!(status, "a paste failed");
				self.state = State::Idle;
				Vec::new()
			},
			None => Vec::new(),
		}
	}

	/// A `DATA` packet of type `mime`.
	fn data(&mut self, mime: &str, body: &[u8]) {
		match &mut self.state {
			State::Idle => {},
			State::Listing { mimes, dot, .. } => {
				// Kitty (and Tern) list the types in one `mime=.` packet's
				// payload; the mode-5522 spec sends one empty packet per type.
				if mime != LISTING {
					mimes.push(mime.to_owned());
				} else if let Some(listing) = decode_text(body) {
					*dot = true;
					mimes.extend(
						listing
							.split_whitespace()
							.filter(|m| *m != LISTING)
							.map(str::to_owned),
					);
				}
			},
			State::Reading { key, data, pending, .. } => {
				if key != mime || body.is_empty() {
					return;
				}
				// DATA boundaries need not align with base64 quanta. Decode
				// complete groups now, including independently padded packets.
				pending.extend(body.iter().copied().filter(|b| !b.is_ascii_whitespace()));
				let whole = pending.len() / 4 * 4;
				let chunk = base64::decode_forgiving(&pending[..whole]);
				pending.drain(..whole);
				match chunk {
					Ok(chunk) => data.extend_from_slice(&chunk),
					Err(error) => {
						tracing::warn!(%error, "a pasted chunk is not base64");
						self.state = State::Idle;
					},
				}
			},
		}
	}

	/// A `DONE` packet: the listing's read request, or the pasted content.
	fn done(&mut self) -> Vec<PasteStep> {
		match std::mem::take(&mut self.state) {
			State::Idle => Vec::new(),
			State::Listing { mimes, dot, pw, primary } => {
				let Some((key, kind)) = chat_offer(mimes.iter().map(String::as_str)) else {
					tracing::debug!(?mimes, "the paste holds no text or image");
					return Vec::new();
				};
				let mut head = String::from("type=read");
				if primary {
					head.push_str(":loc=primary");
				}
				if let Some(pw) = pw {
					let _ = write!(head, ":pw={pw}:name={EVENT_NAME}");
				}
				let encoded = STANDARD.encode(key);
				let packet = if dot {
					format!("\x1b]5522;{head};{encoded}\x07")
				} else {
					format!("\x1b]5522;{head}:mime={encoded}\x07")
				};
				self.state = State::Reading {
					key:     key.to_owned(),
					kind,
					data:    Vec::new(),
					pending: Vec::new(),
				};
				vec![PasteStep::Write(packet.into_bytes())]
			},
			State::Reading { key, kind, mut data, pending } => {
				// Only DONE distinguishes an unpadded tail from a split group.
				if !pending.is_empty() {
					let Ok(tail) = base64::decode_forgiving(&pending) else {
						tracing::warn!("invalid base64 at the end of a paste");
						return Vec::new();
					};
					data.extend(tail);
				}
				if data.is_empty() {
					tracing::debug!(key, "the paste was empty");
					return Vec::new();
				}
				if kind == FileType::PlainText {
					let text = String::from_utf8_lossy(&data)
						.replace("\r\n", "\n")
						.replace('\r', "\n");
					return vec![PasteStep::Text(text)];
				}
				let mime = sniff_picture(&data).unwrap_or(kind).mime().to_owned();
				vec![PasteStep::Image(Attachment::new(data, mime))]
			},
		}
	}
}

/// Base64 text (a `mime` field, a listing) decoded to UTF-8.
fn decode_text(encoded: impl AsRef<[u8]>) -> Option<String> {
	let bytes = base64::decode_python(encoded.as_ref())?;
	String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn an_offered_alias_is_read_verbatim_but_pasted_bytes_determine_the_encoding() {
		let mut paste = Paste::new();
		let key = STANDARD.encode("IMAGE/PJPEG;name=photo");
		paste.feed(b"type=read:status=OK");
		paste.feed(format!("type=read:status=DATA:mime={key}").as_bytes());
		assert_eq!(paste.feed(b"type=read:status=DONE"), [PasteStep::Write(
			format!("\x1b]5522;type=read:mime={key}\x07").into_bytes(),
		)]);
		let gif = b"GIF89a\x01\0\x01\0";
		paste.feed(format!("type=read:status=DATA:mime={key};{}", STANDARD.encode(gif)).as_bytes());
		assert_eq!(paste.feed(b"type=read:status=DONE"), [PasteStep::Image(Attachment::new(
			gif.to_vec(),
			FileType::Gif.mime().to_owned(),
		))]);
	}

	/// The packets Tern sends for a paste offering text and a PNG.
	const ANNOUNCE: [&str; 3] = [
		"type=read:status=OK:pw=c2VjcmV0",
		// base64 "text/plain image/png\n"
		"type=read:status=DATA:mime=Lg==:pw=c2VjcmV0;dGV4dC9wbGFpbiBpbWFnZS9wbmcK",
		"type=read:status=DONE:pw=c2VjcmV0",
	];

	#[test]
	fn a_paste_can_split_a_base64_quantum_across_packets() {
		let mut paste = Paste::new();
		for packet in ANNOUNCE {
			paste.feed(packet.as_bytes());
		}
		paste.feed(b"type=read:status=OK");
		for chunk in ["iVBOR", "w0KGgo="] {
			paste.feed(format!("type=read:status=DATA:mime=aW1hZ2UvcG5n;{chunk}").as_bytes());
		}
		assert_eq!(paste.feed(b"type=read:status=DONE"), [PasteStep::Image(Attachment::new(
			b"\x89PNG\r\n\x1a\n".to_vec(),
			"image/png".into()
		))]);
	}

	#[test]
	fn a_truncated_paste_drops_its_prefix_and_the_next_accepts_unpadded_text() {
		let mut paste = Paste::new();
		for (body, expected) in [("aGVsb", vec![]), ("aGVsbG8", vec![PasteStep::Text("hello".into())])] {
			paste.feed(b"type=read:status=OK");
			paste.feed(b"type=read:status=DATA:mime=dGV4dC9wbGFpbg==");
			paste.feed(b"type=read:status=DONE");
			paste.feed(format!("type=read:status=DATA:mime=dGV4dC9wbGFpbg==;{body}").as_bytes());
			assert_eq!(paste.feed(b"type=read:status=DONE"), expected);
		}
	}

	#[test]
	fn a_paste_event_reads_the_image_it_offers() {
		let mut paste = Paste::new();
		assert_eq!(paste.start(), b"\x1b[?5522h");
		let mut steps = Vec::new();
		for packet in ANNOUNCE {
			steps.extend(paste.feed(packet.as_bytes()));
		}
		// The read names the PNG (base64 "image/png") in kitty's dot form.
		assert_eq!(steps, [PasteStep::Write(
			b"\x1b]5522;type=read:pw=c2VjcmV0:name=UGFzdGUgZXZlbnQ=;aW1hZ2UvcG5n\x07".to_vec()
		)]);
		let reply = [
			"type=read:status=OK",
			// Two chunks, each encoded on its own: "\x89PN" and "G".
			"type=read:status=DATA:mime=aW1hZ2UvcG5n;iVBO",
			"type=read:status=DATA:mime=aW1hZ2UvcG5n;Rw==",
			"type=read:status=DONE",
		];
		let steps: Vec<_> = reply
			.iter()
			.flat_map(|p| paste.feed(p.as_bytes()))
			.collect();
		assert_eq!(steps, [PasteStep::Image(Attachment::new(
			b"\x89PNG".to_vec(),
			"image/png".into()
		))]);
	}
}
