//! What a JSON text comes to in memory, told before it is read. An object of eight bytes takes
//! most of a kilobyte: no factor of the length holds for all texts and is of use for the usual
//! ones. The numbers are checked by `tests/memory.rs`.

/// An object with its first node.
const OBJECT: usize = 700;
/// An entry of an object: its part of the nodes.
const ENTRY: usize = 150;
/// A list with its first places.
const LIST: usize = 176;
/// A further place of a list while it grows.
const PLACE: usize = 96;
/// A text besides its bytes.
const TEXT: usize = 48;

/// The most bytes that the tree of `text` takes, and no less for one that is not JSON.
pub fn tree(text: &[u8]) -> usize {
    let (mut sum, mut inside, mut escaped) = (64, false, false);
    for b in text {
        sum += match (inside, b) {
            (true, _) if escaped => {
                escaped = false;
                1
            }
            (true, b'\\') => {
                escaped = true;
                1
            }
            (true, b'"') => {
                inside = false;
                TEXT
            }
            (true, _) => 1,
            (false, b'"') => {
                inside = true;
                0
            }
            (false, b'{') => OBJECT,
            (false, b':') => ENTRY,
            (false, b'[') => LIST,
            (false, b',') => PLACE,
            _ => 0,
        };
    }
    sum
}

/// To read a reply of the forge and write the answer made of it.
pub fn reply(text: &[u8]) -> usize {
    tree(text) + 4 * text.len()
}

/// To read a request of the zone, and what is kept of it.
pub fn request(text: &[u8]) -> usize {
    3 * tree(text) + 4 * text.len()
}
