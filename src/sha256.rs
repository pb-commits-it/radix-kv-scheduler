//! Self-contained FIPS 180-4 SHA-256 implementation and RKV1 domain-separated chain hash.

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: H0,
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = (u128::from(self.total_bytes) * 8) as u64;

        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buffer[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        for b in &mut self.buffer[self.buf_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

/// Computes `SHA256(b"RKV1" || parent_hash[0..32] || u32_le(block_size) || concat_i(u32_le(tokens[i])))`.
pub fn chain_hash(parent_hash: &[u8; 32], block_size: u32, tokens: &[u32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RKV1");
    h.update(parent_hash);
    h.update(&block_size.to_le_bytes());
    for &t in tokens {
        h.update(&t.to_le_bytes());
    }
    h.finalize()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_prefix_16(hash: &[u8; 32]) -> String {
    hex_encode(&hash[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex_encode(&h.finalize())
    }

    #[test]
    fn fips_180_4_known_answer_tests() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let mut h = Sha256::new();
        let chunk = [b'a'; 1_000];
        for _ in 0..1_000 {
            h.update(&chunk);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn all_23_pinned_rkv1_chain_hash_prefixes() {
        // F01 chain hashes (9 prefixes)
        let s0 = chain_hash(&GENESIS_HASH, 4, &[10, 11, 12, 13]);
        assert_eq!(hex_prefix_16(&s0), "b6f04fcbe24225f8");
        let s1 = chain_hash(&s0, 4, &[20, 21, 22, 23]);
        assert_eq!(hex_prefix_16(&s1), "77b8eded6ae6c82c");
        let w1_0 = chain_hash(&s1, 4, &[101, 102, 103, 104]);
        assert_eq!(hex_prefix_16(&w1_0), "7c24e06057d902f5");
        let w1_1 = chain_hash(&w1_0, 4, &[105, 106, 107, 108]);
        assert_eq!(hex_prefix_16(&w1_1), "b84a8bee49ca3e9e");
        let r1 = chain_hash(&w1_1, 4, &[109, 110, 111, 112]);
        assert_eq!(hex_prefix_16(&r1), "d8b2db5175e50f25");
        let w2_0 = chain_hash(&s1, 4, &[201, 202, 203, 204]);
        assert_eq!(hex_prefix_16(&w2_0), "7fb36ad68887ce71");
        let r2 = chain_hash(&w2_0, 4, &[205, 206, 207, 208]);
        assert_eq!(hex_prefix_16(&r2), "28a67109ec4c0cbe");
        let e0 = chain_hash(&GENESIS_HASH, 4, &[901, 902, 903, 904]);
        assert_eq!(hex_prefix_16(&e0), "4cf13370cffc8967");
        let e1 = chain_hash(&e0, 4, &[905, 906, 907, 908]);
        assert_eq!(hex_prefix_16(&e1), "547c48f4aa484efb");

        // F02 chain hashes (3 prefixes)
        let f02_0 = chain_hash(&GENESIS_HASH, 4, &[1, 2, 3, 4]);
        assert_eq!(hex_prefix_16(&f02_0), "dcba5156d13d0a32");
        let f02_2 = chain_hash(&f02_0, 4, &[5, 6, 7, 9]);
        assert_eq!(hex_prefix_16(&f02_2), "d4578c3717af332a");
        let f02_3 = chain_hash(&f02_0, 4, &[5, 6, 8, 10]);
        assert_eq!(hex_prefix_16(&f02_3), "cff65ff5134b4bb2");

        // F03 / F04 / F06 / F07 standalone & depth-2 hashes (5 prefixes)
        let x30 = chain_hash(&GENESIS_HASH, 4, &[30, 31, 32, 33]);
        assert_eq!(hex_prefix_16(&x30), "f26f82efe969a02b");
        let x40_root = chain_hash(&GENESIS_HASH, 4, &[40, 41, 42, 43]);
        assert_eq!(hex_prefix_16(&x40_root), "384ed3279d832346");
        let x40_child = chain_hash(&x30, 4, &[40, 41, 42, 43]);
        assert_eq!(hex_prefix_16(&x40_child), "5eac0309d17bed5d");
        let x50 = chain_hash(&GENESIS_HASH, 4, &[50, 51, 52, 53]);
        assert_eq!(hex_prefix_16(&x50), "e0dcd8fc8c83bde5");
        let x90 = chain_hash(&GENESIS_HASH, 4, &[90, 91, 92, 93]);
        assert_eq!(hex_prefix_16(&x90), "48d7655e5b82f2da");

        // F05 block_size=16 hashes (4 prefixes)
        let t100: Vec<u32> = (100..116).collect();
        let t200: Vec<u32> = (200..216).collect();
        let t400: Vec<u32> = (400..416).collect();
        let t500: Vec<u32> = (500..516).collect();
        let b16_0 = chain_hash(&GENESIS_HASH, 16, &t100);
        assert_eq!(hex_prefix_16(&b16_0), "41ca8e607b896214");
        let b16_1 = chain_hash(&b16_0, 16, &t200);
        assert_eq!(hex_prefix_16(&b16_1), "d2482019901e7bbd");
        let b16_ag2 = chain_hash(&b16_1, 16, &t400);
        assert_eq!(hex_prefix_16(&b16_ag2), "6c77240f0773fbaf");
        let b16_ag3 = chain_hash(&b16_1, 16, &t500);
        assert_eq!(hex_prefix_16(&b16_ag3), "df69ad7f6be6a9fd");

        // F13 causal isolation hashes (2 prefixes)
        let b_root = chain_hash(&GENESIS_HASH, 4, &[99, 98, 97, 96]);
        assert_eq!(hex_prefix_16(&b_root), "7027e86095f52f42");
        let b_child = chain_hash(&b_root, 4, &[20, 21, 22, 23]);
        assert_eq!(hex_prefix_16(&b_child), "82a6063663eda7a8");
        assert_ne!(b_child, s1);
    }
}
