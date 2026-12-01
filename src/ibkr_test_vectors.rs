//! Test vectors produced by running ibind's OAuth 1.0a reference functions
//! (pycryptodome) on fixed inputs. The RSA keys are throwaway test keys,
//! given as their primes; nothing here opens anything.

pub const SIG_P: &str = "b56f53d7a34c664fd648173349db4377fb3fd0fd97c176f464e0705acbdd4d9102f1e2697b9883932c93be1c6bfa159a365c355f5d2caaf18f30ae44db8cb7d3b8a318f2ab97590a5185ab5ee56d67de00d3f07b6c425f3e807c7d5cd26c51770add184457f9f6006b4d38e5510388382e30ab6473eaa7f865ae4cb871f3b4c7"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const SIG_Q: &str = "bc9f482bcefedc260089e2899e09e2d0ab120835a520b3512c194b6751df720410fb717ee4ca62ac563ea9ded635fb31b6bfd7c917f56af19fdcf73b774b9d876b4912c20453addd3aae06c83d7e04ba401e8b786a0d4b3cb63c167ef0294a90eccb906ee702280a2a24ab180a21c92f6befa8109e2818343267b88344c61141"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const ENC_P: &str = "c35e83ea19550fdb183291c7bc371063921642c977078ffd72e018af836180fb8b21a879a287d84cfcda0649bc1269d780b7bb194e3b87acb4de7a27f7c4c8b31e343fb74c3f84929c4769f53193562d5460dc01c65582de0cab8c578b75c9b3bd0533666e4de2579975dd78586636bd2b3b710820f31b37f08c80eb68b83251"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const ENC_Q: &str = "e12d0124fe99113787247a5152613f6246f5122d52ac164d2cfeace1d840d4fd8c00a319d79458033baa071ebe8b2e4096684c5154f7dc299391094a1400f2355de9cd45e7c4b60eb812877a7ace08cea54b3440342e1d108aceabbd3a3cee29f7d8dc2aaa09a3d45a18e7689deb7a33ab57f8d311de1dd735b4cdaec49127e5"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const RSA_E: u64 = 65537;
pub const ACCESS_TOKEN_SECRET: &str = "PLiR6I9B4aIN/ivJmv45sM1juoZ38kxrMDJZFzjZgLqiJ9Ctds/RnZ1LI1beXks8qLrvwX2FA26TRpqjx8tPzX82yNlrwp6EBQUcmytkX9sDPJLYAYyIBlhfSAF3C+NbCFOiZhXbNERpbhwM2FbC6LvnTFTJMr7eB+DDNwqlIvesNZkHLsBDDsUVrzRox7VDmbJzMFoL7VMsqI/g9wZ09cZzrBahHakBcTkDzN+tfBQpDtMMaeTy11hySh2N9xIe+xNM8yoqBYHFiCqUFfre2pqQwVX7Bw5wc2BMZp+yLH3ONLpqO0Z3FPOQyey319Ejdvhqa88OdSgngsb/zmu8IA=="; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const PREPEND: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const DH_PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const CONSUMER_KEY: &str = "TESTCONS1"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const ACCESS_TOKEN: &str = "0a1b2c3d4e5f6a7b8c9d"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const REALM: &str = "limited_poa"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const URL: &str = "https://api.ibkr.com/v1/api/oauth/live_session_token"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const NONCE: &str = "AbCdEfGh01234567"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const TIMESTAMP: &str = "1764500000"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const BASE_STRING: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20POST&https%3A%2F%2Fapi.ibkr.com%2Fv1%2Fapi%2Foauth%2Flive_session_token&diffie_hellman_challenge%3D630e2900be4a3b0ea594f4ecaacc07443558f7c7aedc9ea5f8f96686388ef277555bbc0ce4560d6f3079035846011d861f20514f4bc79d12f8788697d2c58585c9627fc8ef4ec41f383a4f9a44be49dbf185e8bf833cf46c930b750d184db81fd35c43571dd4d7eafcadc9382a134be241600cf4265e5b50663449a62c7e7f88572ddd06290f8acb030543267f0e2f418ffca35028e244040a7f1ea78b7a84945152cf0d8d968a16350f7625efef17db2bd74a50d4cb07b411779f1d0783eeaf913bd46eecda3ab41e1a44d00d6cda8c2f0939835db09d053070bf543955dfd5c23800b649754ae861b98e89c7416ae1350957f52148b0b9c43e861f6bbc868b%26oauth_consumer_key%3DTESTCONS1%26oauth_nonce%3DAbCdEfGh01234567%26oauth_signature_method%3DRSA-SHA256%26oauth_timestamp%3D1764500000%26oauth_token%3D0a1b2c3d4e5f6a7b8c9d"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const SIGNATURE: &str = "Sst9RdWK6sR1Tvr%2F85DLrrB2dE2q6GTaL4%2FEcy0xT9ykSawg1sw3NPlcSvCFyNAZZr8L%2Fn%2Bw3uOyHLypfZlyNUfodN2Ww%2BdewvLqIUffXCmMhZO0z2mPSZXa8cWBas4Yyzeco7NquRwdyBURn%2FE9JNDVzz8Kfabzs8mTYdV4IPxgJy0C0idkKr926jqZjmIU2oHWSc%2BFACCXlIg0q8hITr6y7oLqmIV2oe1wj6geO4NekTRJRp%2FYPUe5b9UfDFWQOcp%2BKurTgW1LqluF1kyycWLU0LTvpdTOVqTiFpeRPM9UPqd%2Bzh6lJmqTkV%2F9StG1VYyCjrUnyucziaWSuJROnA%3D%3D"; // hearth-vault:allow gitleaks:allow (synthetic test vector)
pub const AUTHORIZATION: &str = "OAuth realm=\"limited_poa\", diffie_hellman_challenge=\"630e2900be4a3b0ea594f4ecaacc07443558f7c7aedc9ea5f8f96686388ef277555bbc0ce4560d6f3079035846011d861f20514f4bc79d12f8788697d2c58585c9627fc8ef4ec41f383a4f9a44be49dbf185e8bf833cf46c930b750d184db81fd35c43571dd4d7eafcadc9382a134be241600cf4265e5b50663449a62c7e7f88572ddd06290f8acb030543267f0e2f418ffca35028e244040a7f1ea78b7a84945152cf0d8d968a16350f7625efef17db2bd74a50d4cb07b411779f1d0783eeaf913bd46eecda3ab41e1a44d00d6cda8c2f0939835db09d053070bf543955dfd5c23800b649754ae861b98e89c7416ae1350957f52148b0b9c43e861f6bbc868b\", oauth_consumer_key=\"TESTCONS1\", oauth_nonce=\"AbCdEfGh01234567\", oauth_signature=\"Sst9RdWK6sR1Tvr%2F85DLrrB2dE2q6GTaL4%2FEcy0xT9ykSawg1sw3NPlcSvCFyNAZZr8L%2Fn%2Bw3uOyHLypfZlyNUfodN2Ww%2BdewvLqIUffXCmMhZO0z2mPSZXa8cWBas4Yyzeco7NquRwdyBURn%2FE9JNDVzz8Kfabzs8mTYdV4IPxgJy0C0idkKr926jqZjmIU2oHWSc%2BFACCXlIg0q8hITr6y7oLqmIV2oe1wj6geO4NekTRJRp%2FYPUe5b9UfDFWQOcp%2BKurTgW1LqluF1kyycWLU0LTvpdTOVqTiFpeRPM9UPqd%2Bzh6lJmqTkV%2F9StG1VYyCjrUnyucziaWSuJROnA%3D%3D\", oauth_signature_method=\"RSA-SHA256\", oauth_timestamp=\"1764500000\", oauth_token=\"0a1b2c3d4e5f6a7b8c9d\""; // hearth-vault:allow gitleaks:allow (synthetic test vector)

pub struct Case {
    pub dh_random: &'static str,
    pub dh_challenge: &'static str,
    pub dh_response: &'static str,
    pub k_bytes: &'static str,
    pub k_top_bit_pad: bool,
    pub lst: &'static str,
    pub lst_signature: &'static str,
}

/// The first case's `K` has its top bit set (encoded with a leading 0x00);
/// the second's does not.
pub const CASES: [Case; 2] = [
    Case {
        dh_random: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdf2", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        dh_challenge: "630e2900be4a3b0ea594f4ecaacc07443558f7c7aedc9ea5f8f96686388ef277555bbc0ce4560d6f3079035846011d861f20514f4bc79d12f8788697d2c58585c9627fc8ef4ec41f383a4f9a44be49dbf185e8bf833cf46c930b750d184db81fd35c43571dd4d7eafcadc9382a134be241600cf4265e5b50663449a62c7e7f88572ddd06290f8acb030543267f0e2f418ffca35028e244040a7f1ea78b7a84945152cf0d8d968a16350f7625efef17db2bd74a50d4cb07b411779f1d0783eeaf913bd46eecda3ab41e1a44d00d6cda8c2f0939835db09d053070bf543955dfd5c23800b649754ae861b98e89c7416ae1350957f52148b0b9c43e861f6bbc868b", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        dh_response: "91c1b2867de1ae3b219902e001ea958c3b361808ef935ae11335308da3b3d1b1646e53d5ef7b2187d577110d50990cabc0a1e28c5cfd1a989aa815b9b7767d3a638444bc15de36558143e398170c54c3eb9406b9899d2dd2deea1959811bde9e87b72c6e28ace6f40c51af28b70da5b1d28482f263ee8678177afd5a3516d43788f44a8fd8d8d4027f6c6996af58eec7751b79bae74485066f77147d58c8b1cd9b8d133a64657c4c8c096c9d968e3fd0d87189ff84968ca6743c3be9116df1a5e80a765d3c2619dfe3e26dc47f40b556b95ec54484bbf9e0d2d16d2193c7d1efd8036cbf169ed387d1b88358529e65627cb9948c7442d9f719c4dedbd78944f2", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        k_bytes: "00928be09284a96b309b359e2734e48bc35b0b5f7b30dc4cf5fc100736b4c225db598531ebf1b1f6f3a2666afbeff45b3d80dcdd25c4b4320473f2bcf3066a6f7537ca6099910cc1805a17d74a19018e16edcb28aa113d76d445d427d5542bf4f2bc6019f6b5b9baf332528ef035baa75221a1976d3437d64206ac4f5ba15bdb325443f0cc949e844e7f0367b2fa9be6c62946fbf6757e24e2e11502a1abbd7e884b0d5f395e52cd29254c7f0d1b6f7be261c3bddadd9e50628bfcd5d12e0bfb700ee31dcaff85becef9cbd5225ebba5360d2eaa03b375d5f935603378aa34305acbf88352c152df0d9574e40f2c64ca0c3f1af9b0c6b944e94641adcb3d570ccf", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        lst: "27jV3l0JcBq6+7Ku4Dws2HSVTqQ=", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        lst_signature: "0ab7e22285311466f50c7f88d9ff58321da09f6a", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        k_top_bit_pad: true,
    },
    Case {
        dh_random: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        dh_challenge: "6c61c52017c94761c018909a61e0c9bc507583ed462e1ea32e800a13faf8cafa6b6fdefff2b21bdac48ae3989e13a583fdbbf3cd566ecccc911f34bc353c58457720c40226e8815e1cb96dffad7b38c619cd562f8ebc9795b6e131663e8c3bfd33c0b0e925ae36db811166ad93de9572a39b27fd3da16da13586b7fa02153793243796b50fc220b347c900442ecf93ac0345975777d9a998cbf4ff153da14f98e5ba49447beb49abcd4682c21a049bfd400691cd66626d851525173df2450b2c6782e73e66a0b997ddf219f71a3078476a0b2a6a9572b2ac595e8466ff2bc4a3cddefba5a126b172f466001a7245ef422eac20609829d5fe9887d0c3ed7790d1", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        dh_response: "91c1b2867de1ae3b219902e001ea958c3b361808ef935ae11335308da3b3d1b1646e53d5ef7b2187d577110d50990cabc0a1e28c5cfd1a989aa815b9b7767d3a638444bc15de36558143e398170c54c3eb9406b9899d2dd2deea1959811bde9e87b72c6e28ace6f40c51af28b70da5b1d28482f263ee8678177afd5a3516d43788f44a8fd8d8d4027f6c6996af58eec7751b79bae74485066f77147d58c8b1cd9b8d133a64657c4c8c096c9d968e3fd0d87189ff84968ca6743c3be9116df1a5e80a765d3c2619dfe3e26dc47f40b556b95ec54484bbf9e0d2d16d2193c7d1efd8036cbf169ed387d1b88358529e65627cb9948c7442d9f719c4dedbd78944f2", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        k_bytes: "28768a505b2351cccf0732024a134ec8bae30889ca4b3c43f11cb6a6f78d8c6ead356961ef74ebe1eedd08689a15b245fadc503d218229b643225b35b09aa89aa7e40f34af3963bfde4a517d3bca5080c97cae2391271619fd696b11eb5bd282b8ee8b1e13bf7b65cc4ccd2607f671e168c57adcef1618481ce29ac3125151afd4900c895d739fa60de421512f22e9f7edcd301bf01456920392a61bda57aa39ee1e2300bdd56718bb74af7eb45cb5d8ad89eef7d4c840db3bdc5313c2991bfc20e2e05b4b4396ee5b4ee5a7b514bcad27cf9d40782ced69c1c60233943a168654f3113ce09aea68813729f8859f980933c58abe4bb485a66e63853287c9a082", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        lst: "5cd1NWqer62/D0YaKe3BPCt2y4g=", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        lst_signature: "3daf6999ce09549017db8b108c12a3eeb62a3063", // hearth-vault:allow gitleaks:allow (synthetic test vector)
        k_top_bit_pad: false,
    },
];

/// `(value, to_byte_array(value) as hex)`.
pub const TO_BYTE_ARRAY: &[(u64, &str)] = &[
    (1, "01"),
    (127, "7f"),
    (128, "0080"),
    (255, "00ff"),
    (256, "0100"),
    (32767, "7fff"),
    (32768, "008000"),
    (11259375, "00abcdef"),
];
