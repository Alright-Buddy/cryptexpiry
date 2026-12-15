import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey; // @expect PQ001

class Crypto {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // @expect PQ002
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA"); // @expect PQ001
        keyGen.initialize(1024); // @expect PQ301
        KeyPairGenerator.getInstance("DSA").initialize(1024); // @expect PQ005 PQ301
        Signature s = Signature.getInstance("SHA256withECDSA"); // @expect PQ002
        Signature t = Signature.getInstance("SHA1withRSA"); // @expect PQ001 PQ007
        KeyAgreement ka = KeyAgreement.getInstance("DH"); // @expect PQ005
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding"); // @expect PQ303
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding"); // @expect
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // @expect PQ001
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic(); // @expect PQ001
        ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1"); // @expect PQ002
        pool.initialize(1024); // @expect
        ECBackend backend = new ECBackend(); // @expect
        /* RSA in a block comment */ int answer = 42; // @expect
    }
}
