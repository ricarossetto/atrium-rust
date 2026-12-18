//! SHA-256 e SHA-1 puros (sem dependências com C), usados nas identidades
//! estáveis de intimações (`sha256`) e nas impressões digitais de expedientes
//! PJe (`sha1` truncado em 20 hex, como no Senda).
//!
//! Implementações diretas do FIPS 180-4 e do FIPS 180-1/2, verificadas pelos
//! vetores oficiais nos testes. Mantidas locais para não exigir compilador C
//! na VPS.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Calcula o SHA-256 de `dados` e devolve o resumo em hexadecimal minúsculo.
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = sha256(dados);
    let mut texto = String::with_capacity(64);
    for byte in digest {
        texto.push_str(&format!("{byte:02x}"));
    }
    texto
}

/// Calcula o SHA-256 de um texto (UTF-8) em hexadecimal minúsculo.
pub fn sha256_hex_texto(texto: &str) -> String {
    sha256_hex(texto.as_bytes())
}

/// Calcula o SHA-256 de `dados` devolvendo os 32 bytes do resumo.
pub fn sha256(dados: &[u8]) -> [u8; 32] {
    let mut estado = H0;
    let bit_len = (dados.len() as u64).wrapping_mul(8);
    let mut mensagem = dados.to_vec();
    mensagem.push(0x80);
    while mensagem.len() % 64 != 56 {
        mensagem.push(0);
    }
    mensagem.extend_from_slice(&bit_len.to_be_bytes());

    for bloco in mensagem.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, palavra) in bloco.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([palavra[0], palavra[1], palavra[2], palavra[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            estado[0], estado[1], estado[2], estado[3], estado[4], estado[5], estado[6], estado[7],
        );
        for i in 0..64 {
            let soma1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let escolha = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(soma1)
                .wrapping_add(escolha)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let soma0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maioria = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = soma0.wrapping_add(maioria);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        estado[0] = estado[0].wrapping_add(a);
        estado[1] = estado[1].wrapping_add(b);
        estado[2] = estado[2].wrapping_add(c);
        estado[3] = estado[3].wrapping_add(d);
        estado[4] = estado[4].wrapping_add(e);
        estado[5] = estado[5].wrapping_add(f);
        estado[6] = estado[6].wrapping_add(g);
        estado[7] = estado[7].wrapping_add(h);
    }

    let mut resumo = [0u8; 32];
    for (i, palavra) in estado.iter().enumerate() {
        resumo[i * 4..i * 4 + 4].copy_from_slice(&palavra.to_be_bytes());
    }
    resumo
}

/// Calcula o SHA-1 de `dados` (FIPS 180-1) devolvendo os 20 bytes do resumo.
/// Usado apenas em impressões digitais determinísticas de expedientes PJe,
/// reproduzindo `createHash('sha1')` do Senda; não é usado em segurança.
pub fn sha1(dados: &[u8]) -> [u8; 20] {
    let mut estado: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (dados.len() as u64).wrapping_mul(8);
    let mut mensagem = dados.to_vec();
    mensagem.push(0x80);
    while mensagem.len() % 64 != 56 {
        mensagem.push(0);
    }
    mensagem.extend_from_slice(&bit_len.to_be_bytes());

    for bloco in mensagem.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, palavra) in bloco.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([palavra[0], palavra[1], palavra[2], palavra[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (estado[0], estado[1], estado[2], estado[3], estado[4]);
        for (i, palavra) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*palavra);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        estado[0] = estado[0].wrapping_add(a);
        estado[1] = estado[1].wrapping_add(b);
        estado[2] = estado[2].wrapping_add(c);
        estado[3] = estado[3].wrapping_add(d);
        estado[4] = estado[4].wrapping_add(e);
    }

    let mut resumo = [0u8; 20];
    for (i, palavra) in estado.iter().enumerate() {
        resumo[i * 4..i * 4 + 4].copy_from_slice(&palavra.to_be_bytes());
    }
    resumo
}

/// SHA-1 em hexadecimal minúsculo.
pub fn sha1_hex(dados: &[u8]) -> String {
    let mut texto = String::with_capacity(40);
    for byte in sha1(dados) {
        texto.push_str(&format!("{byte:02x}"));
    }
    texto
}

/// SHA-1 de texto UTF-8 em hexadecimal minúsculo.
pub fn sha1_hex_texto(texto: &str) -> String {
    sha1_hex(texto.as_bytes())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn vetores_oficiais_do_sha1() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn vetores_oficiais_do_sha256() {
        // Vetores públicos do FIPS 180-4 (incluem bloco único e múltiplos blocos).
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
        assert_eq!(
            sha256_hex(b"a".repeat(1_000_000).as_slice()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
