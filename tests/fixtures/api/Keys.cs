using var rsa = new RSACryptoServiceProvider(1024); // @expect PQ001 PQ301
var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // @expect PQ002
var ecdh = ECDiffieHellman.Create(); // @expect PQ002
other.KeySize = 1024; // @expect PQ301
aes.Mode = CipherMode.ECB; // @expect PQ303
var godotKey = new CryptoKey(); // @expect PQ302
var rates = ecb_rates.Fetch(); // @expect
