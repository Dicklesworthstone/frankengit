//! The smart-protocol wire format, by `fgit-wire`: pkt-lines and the reference
//! advertisement every `git clone` starts with.

use fgit_wire::{
    encode_packets, Capabilities, GitObjectFormat, Packet, PktLineDecoder, V1Advertisement,
    WireLimits,
};

use crate::json::{Json, Out};
use crate::{bytes_field, text, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "advert" => advert(req, out),
        _ => Err(format!("unknown op `wire.{name}`")),
    }
}

/// Decodes an upload-pack advertisement exactly as fetched from `info/refs`, in protocol v0 or
/// v2, and re-encodes it to show that nothing was lost.
fn advert(req: &Json, out: &mut Out) -> Result<(), String> {
    let bytes = bytes_field(req, "bytes")?;
    let limits = WireLimits::default();
    out.n("bytes", bytes.len() as i64);
    let mut decoder = PktLineDecoder::new(limits.clone()).map_err(|e| format!("{e:?}"))?;
    let decoded = decoder.push(&bytes).and_then(|packets| decoder.finish().map(|()| packets));
    let packets = match decoded {
        Ok(packets) => packets,
        Err(e) => {
            out.s("stage", "pkt-line")
                .s("refusal", &variant(&e))
                .s("detail", &e.to_string());
            return Ok(());
        }
    };
    out.arr_at("packets");
    let mut at = 0usize;
    for p in &packets {
        let (kind, len, body) = match p {
            Packet::Data(data) => ("data", data.len() + 4, text(data)),
            Packet::Flush => ("flush", 4, String::new()),
            Packet::Delimiter => ("delim", 4, String::new()),
            Packet::ResponseEnd => ("end", 4, String::new()),
        };
        out.obj().n("at", at as i64).s("kind", kind).n("len", len as i64).s("text", &body).end_obj();
        at += len;
    }
    out.end_arr();
    // Smart HTTP puts `# service=git-upload-pack` and a flush before the advertisement itself.
    let body: &[Packet] = match packets.as_slice() {
        [Packet::Data(first), Packet::Flush, rest @ ..] if first.starts_with(b"# service=") => {
            out.s("service", text(&first[10..]).trim_end());
            rest
        }
        all => all,
    };
    if matches!(body.first(), Some(Packet::Data(d)) if d == b"version 2\n") {
        out.s("protocol", "v2");
        match Capabilities::parse_v2_advertisement(body, &limits) {
            Ok(caps) => {
                capabilities(&caps, out);
                out.s("stage", "parsed");
            }
            Err(e) => {
                out.s("stage", "advertisement")
                    .s("refusal", &variant(&e))
                    .s("detail", &e.to_string());
            }
        }
        return Ok(());
    }
    out.s("protocol", "v0");
    match V1Advertisement::parse(body, GitObjectFormat::Sha1, &limits) {
        Ok(ad) => {
            out.arr_at("refs");
            for r in &ad.refs {
                out.obj().s("name", &text(&r.name)).s("oid", &r.oid.to_string()).end_obj();
            }
            out.end_arr();
            capabilities(&ad.capabilities, out);
            let same = ad
                .encode(&limits)
                .and_then(|p| encode_packets(&p, &limits))
                .map(|re| packets_bytes(body, &limits).is_some_and(|orig| orig == re));
            out.b("reencodes_exactly", matches!(same, Ok(true)));
            out.s("stage", "parsed");
        }
        Err(e) => {
            out.s("stage", "advertisement")
                .s("refusal", &variant(&e))
                .s("detail", &e.to_string());
        }
    }
    Ok(())
}

fn packets_bytes(packets: &[Packet], limits: &WireLimits) -> Option<Vec<u8>> {
    encode_packets(packets, limits).ok()
}

fn capabilities(caps: &Capabilities, out: &mut Out) {
    out.arr_at("capabilities");
    for c in caps.entries() {
        out.obj()
            .s("name", &text(&c.name))
            .opt_s("value", c.value.as_deref().map(text).as_deref())
            .end_obj();
    }
    out.end_arr();
}
