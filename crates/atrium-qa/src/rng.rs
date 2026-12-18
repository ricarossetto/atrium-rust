//! RNG determinístico (SplitMix64) para o harness de fuzz.
//!
//! Não é criptográfico: serve apenas para gerar e mutar entradas sintéticas de
//! forma reprodutível a partir de uma seed. A mesma seed produz a mesma
//! sequência em qualquer plataforma.

/// Gerador determinístico SplitMix64.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Cria o gerador com a seed informada.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Próximo `u64` da sequência.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }

    /// Próximo `u32` da sequência (bits altos do `u64`).
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Valor uniforme em `0..upper` (0 quando `upper == 0`), com rejeição
    /// para não introduzir viés de módulo.
    pub fn below(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            return 0;
        }
        let accepted = u64::MAX - (u64::MAX % upper);
        loop {
            let value = self.next_u64();
            if value < accepted {
                return value % upper;
            }
        }
    }

    /// Índice uniforme em `0..len` (0 quando `len == 0`).
    pub fn index(&mut self, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        self.below(len as u64) as usize
    }

    /// `true` com a probabilidade informada em porcentagem (0..=100).
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent.min(100)
    }

    /// `true` ou `false` com a mesma probabilidade.
    pub fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    /// Elemento aleatório de uma fatia não vazia; `None` se vazia.
    pub fn pick<'a, T>(&mut self, values: &'a [T]) -> Option<&'a T> {
        if values.is_empty() {
            return None;
        }
        values.get(self.index(values.len()))
    }

    /// `len` bytes pseudoaleatórios.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut output = Vec::with_capacity(len);
        while output.len() < len {
            output.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        output.truncate(len);
        output
    }

    /// Texto alfanumérico ASCII de `len` caracteres.
    pub fn alnum(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..len)
            .map(|_| {
                let index = self.index(ALPHABET.len());
                char::from(ALPHABET[index])
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesma_seed_mesma_sequencia_e_seeds_diferentes_divergem() {
        let mut first = DeterministicRng::new(42);
        let mut second = DeterministicRng::new(42);
        let mut other = DeterministicRng::new(43);
        let sequence_a: Vec<u64> = (0..16).map(|_| first.next_u64()).collect();
        let sequence_b: Vec<u64> = (0..16).map(|_| second.next_u64()).collect();
        assert_eq!(sequence_a, sequence_b);
        assert_ne!(sequence_a[0], other.next_u64());
    }

    #[test]
    fn below_respeita_o_limite() {
        let mut rng = DeterministicRng::new(7);
        for upper in [1u64, 2, 3, 10, 1000] {
            for _ in 0..100 {
                assert!(rng.below(upper) < upper);
            }
        }
        assert_eq!(rng.below(0), 0);
        assert_eq!(rng.index(0), 0);
        assert!(rng.pick::<u8>(&[]).is_none());
    }
}
