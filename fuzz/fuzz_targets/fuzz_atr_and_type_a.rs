#![no_main]

use libfuzzer_sys::fuzz_target;
use nfctap_core::atr::parse_atr;
use nfctap_core::iso7816::{ApduTransport, CommandApdu, Iso7816Card, ResponseApduRef};
use nfctap_core::type_a::{MifareKeyType, TypeAMemoryCard};

struct FuzzTransport<'a> {
    response: &'a [u8],
}

impl ApduTransport for FuzzTransport<'_> {
    type Error = ();

    fn transmit_apdu(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.response.to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_atr(data);

    if let Ok(parsed) = ResponseApduRef::parse(data) {
        let _ = parsed.is_ok();
        let _ = parsed.status_error();
        let _ = parsed.into_result();
    }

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
});
