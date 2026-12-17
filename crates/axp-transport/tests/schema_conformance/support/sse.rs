//! Read server-sent events from a `reqwest` response.

pub struct Block {
    pub data: String,
}

fn find_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2));
    let crlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

fn parse_block(block: &[u8]) -> Option<Block> {
    let text = String::from_utf8_lossy(block);
    let data: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with(':'))
        .filter_map(|l| l.strip_prefix("data:"))
        .map(str::trim_start)
        .collect();
    if data.is_empty() {
        return None;
    }
    Some(Block {
        data: data.join("\n"),
    })
}

/// Next block that has data, or `None` when the stream ends.
pub async fn next_block(resp: &mut reqwest::Response, buf: &mut Vec<u8>) -> Option<Block> {
    loop {
        if let Some((pos, len)) = find_boundary(buf) {
            let block: Vec<u8> = buf.drain(..pos + len).collect();
            if let Some(parsed) = parse_block(&block) {
                return Some(parsed);
            }
            continue;
        }
        match resp.chunk().await.expect("SSE chunk") {
            Some(chunk) => buf.extend_from_slice(&chunk),
            None => {
                let tail = std::mem::take(buf);
                return parse_block(&tail);
            }
        }
    }
}
