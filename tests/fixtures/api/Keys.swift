let signing = P256.Signing.PrivateKey() // @expect PQ002
let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] // @expect PQ001
let agreement = Curve25519.KeyAgreement.PrivateKey() // @expect PQ004
let options = CCOptions(kCCOptionECBMode) // @expect PQ303
