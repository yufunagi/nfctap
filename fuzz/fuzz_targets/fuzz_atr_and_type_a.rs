#![no_main]

use libfuzzer_sys::fuzz_target;
use nfctap_core::atr::parse_atr;
use nfctap_core::iso7816::{
    ApduTransport, CommandApdu, Iso7816Card, RawApduTransport, RawIso7816Card, ResponseApduRef,
};
use nfctap_core::type_a::{
    MifareKeyType, NtagCapabilityContainer, RawTypeAMemoryCard, TypeAMemoryCard, decode_ndef_tlv,
    encode_ndef_tlv_into,
};

struct FuzzTransport<'a> {
    response: &'a [u8],
}

impl ApduTransport for FuzzTransport<'_> {
    type Error = ();

    fn transmit_apdu(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.response.to_vec())
    }
}

impl RawApduTransport for FuzzTransport<'_> {
    type Error = ();

    fn transmit_apdu_raw(&mut self, _apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error> {
        let n = self.response.len().min(rx.len());
        rx[..n].copy_from_slice(&self.response[..n]);
        Ok(n)
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_atr(data);

    if let Ok(parsed) = ResponseApduRef::parse(data) {
        let _ = parsed.is_ok();
        let _ = parsed.status_error();
        let _ = parsed.into_result();
    }

    if data.len() >= 4 {
        let _ = NtagCapabilityContainer::parse([data[0], data[1], data[2], data[3]]);
    }
    let _ = decode_ndef_tlv(data);
    let mut tlv_out = [0u8; 300];
    let _ = encode_ndef_tlv_into(data, &mut tlv_out);

    let mut tag = TypeAMemoryCard::new(FuzzTransport { response: data });
    let _ = tag.uid();
    let _ = tag.ats();
    let page = data.first().copied().unwrap_or(0) as u16;
    let len = data.get(1).copied().unwrap_or(4);
    let _ = tag.read_blocks(page, len);
    let _ = tag.write_block(page, data);
    let _ = tag.load_key(0, &[0xFF; 6]);
    let _ = tag.authenticate(0, MifareKeyType::KeyA, 0);

    let mut iso = Iso7816Card::new(FuzzTransport { response: data });
    let cmd = CommandApdu::new(0x00, 0xB0, 0x00, 0x00).with_le(16);
    let _ = iso.transmit(&cmd);
    let _ = iso.pin_retries_left(0x80);

    // Zero-allocation RawIso7816Card & RawTypeAMemoryCard paths
    let mut tx_buf = [0u8; 64];
    let mut rx_buf = [0u8; 64];
    let mut out_buf = [0u8; 64];
    let mut raw_iso =
        RawIso7816Card::new(FuzzTransport { response: data }, &mut tx_buf, &mut rx_buf);
    let _ = raw_iso.transmit_into(&cmd, &mut out_buf);
    let _ = raw_iso.pin_retries_left(0x80);

    let mut raw_tag =
        RawTypeAMemoryCard::new(FuzzTransport { response: data }, &mut tx_buf, &mut rx_buf);
    let _ = raw_tag.read_pages_into(page, &mut out_buf[..16]);
    let _ = raw_tag.read_cc();
    let _ = raw_tag.read_ndef_into(&mut out_buf);
    let _ = raw_tag.write_ndef(data);
});
