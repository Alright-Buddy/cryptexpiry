const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }); // @expect PQ002
const ecdh = crypto.createECDH('prime256v1'); // @expect PQ002
const dh = crypto.createDiffieHellman(2048); // @expect PQ005
const key = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024 }, true, ['sign']); // @expect PQ001 PQ301
const cipher = crypto.createCipheriv('aes-256-ecb', k, null); // @expect PQ303
const link = "https://example.com/docs#ecb"; // @expect
// RSA mentioned only in a comment: lowered, not a code finding
