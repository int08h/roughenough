use divan::counter::BytesCount;
use divan::{AllocProfiler, Bencher, black_box_drop};
use roughenough_protocol::cursor::ParseCursor;
use roughenough_protocol::request::Request;
use roughenough_protocol::response::Response;
use roughenough_protocol::tags::Nonce;
use roughenough_protocol::util::test_utils::{build_msg, frame, parse_entries, replace_value};
use roughenough_protocol::wire::{FromFrame, ToWire};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

fn main() {
    divan::main();
}

/// Wire bytes of a version list: version 1 followed by `count - 1` consecutive
/// experimental versions ending at 0x80000384, the one version this implementation
/// recognizes. Strictly ascending.
fn version_list_bytes(count: usize) -> Vec<u8> {
    let count = count as u32;
    let experimental = (0..count - 1).map(|i| 0x8000_0384 - (count - 2) + i);
    std::iter::once(1u32)
        .chain(experimental)
        .flat_map(u32::to_le_bytes)
        .collect()
}

mod request {
    use super::*;

    #[divan::bench(min_time = 0.250)]
    fn parse(bencher: Bencher) {
        let raw = &include_bytes!("../testdata/p384-request.104172a3");

        bencher
            .counter(BytesCount::new(raw.len()))
            .with_inputs(|| raw.to_vec())
            .bench_local_refs(|data| {
                let mut cursor = ParseCursor::new(data);
                black_box_drop(Request::from_frame(&mut cursor).unwrap())
            })
    }

    /// The most VER entries RFC 5.1.1 permits: the longest version scan a
    /// client can force on the server per request.
    #[divan::bench(min_time = 0.250)]
    fn parse_ver32(bencher: Bencher) {
        let ver = version_list_bytes(32);
        // Pad to the 1024-byte minimum: 12 framing + 32 header + 980 values
        let padding = 980 - ver.len() - 32 - 4;
        let entries = [
            (*b"VER\x00", ver),
            (*b"NONC", vec![0x42u8; 32]),
            (*b"TYPE", 0u32.to_le_bytes().to_vec()),
            (*b"ZZZZ", vec![0u8; padding]),
        ];
        let raw = frame(&build_msg(&entries));
        assert_eq!(raw.len(), 1024);

        bencher
            .counter(BytesCount::new(raw.len()))
            .with_inputs(|| raw.clone())
            .bench_local_refs(|data| {
                let mut cursor = ParseCursor::new(data);
                black_box_drop(Request::from_frame(&mut cursor).unwrap())
            })
    }

    #[allow(clippy::unit_arg)]
    #[divan::bench(min_time = 0.250)]
    fn create(bencher: Bencher) {
        let n = [42u8; 32];
        let nonce = Nonce::from(n);

        bencher
            .with_inputs(|| vec![0u8; 1024])
            .bench_local_refs(|buf| {
                let mut cursor = ParseCursor::new(buf);
                let r = divan::black_box(Request::new(&nonce));
                black_box_drop(r.to_wire(&mut cursor).unwrap())
            });
    }
}

mod response {
    use super::*;

    #[divan::bench(min_time = 0.250)]
    fn parse_path0(bencher: Bencher) {
        let raw = &include_bytes!("../testdata/p384-response.104172a3");

        bencher
            .counter(BytesCount::new(raw.len()))
            .with_inputs(|| raw.to_vec())
            .bench_local_refs(|data| {
                let mut cursor = ParseCursor::new(data);
                black_box_drop(Response::from_frame(&mut cursor).unwrap())
            })
    }

    #[divan::bench(min_time = 0.250)]
    fn parse_path6(bencher: Bencher) {
        let raw = &include_bytes!("../testdata/p384-response.path6.index2.4c16c619");

        bencher
            .counter(BytesCount::new(raw.len()))
            .with_inputs(|| raw.to_vec())
            .bench_local_refs(|data| {
                let mut cursor = ParseCursor::new(data);
                black_box_drop(Response::from_frame(&mut cursor).unwrap())
            })
    }

    /// The recorded response with its VERS list replaced by `count` entries
    fn response_with_vers(count: usize) -> Vec<u8> {
        let framed = include_bytes!("../testdata/p384-response.104172a3");
        let msg = &framed[12..];

        let srep = parse_entries(msg)
            .into_iter()
            .find(|(tag, _)| tag == b"SREP")
            .map(|(_, value)| value)
            .unwrap();
        let new_srep = replace_value(&srep, *b"VERS", &version_list_bytes(count));

        frame(&replace_value(msg, *b"SREP", &new_srep))
    }

    #[divan::bench(min_time = 0.250, args = [13, 32])]
    fn parse_vers(bencher: Bencher, count: usize) {
        let raw = response_with_vers(count);

        bencher
            .counter(BytesCount::new(raw.len()))
            .with_inputs(|| raw.clone())
            .bench_local_refs(|data| {
                let mut cursor = ParseCursor::new(data);
                black_box_drop(Response::from_frame(&mut cursor).unwrap())
            })
    }
}
