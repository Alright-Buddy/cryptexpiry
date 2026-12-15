fn keys() -> Result<()> {
    let key = RsaPrivateKey::new(&mut rng, 1024)?; // @expect PQ001 PQ301
    let sk = p256::ecdsa::SigningKey::random(&mut OsRng); // @expect PQ002
    let k = k256::SecretKey::random(&mut OsRng); // @expect PQ010
    let pk = Rsa::generate(3072)?; // @expect PQ001
    let enc = ecb::Encryptor::<Aes128>::new(&key.into()); // @expect PQ006 PQ303
    Ok(())
}
