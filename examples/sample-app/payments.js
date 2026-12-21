const crypto = require("crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecdh = crypto.createECDH("prime256v1");

function legacyToken(secret) {
  const c = crypto.createCipheriv("des-ede3-cbc", secret, Buffer.alloc(8));
  return c;
}

function checksum(body) {
  return crypto.createHash("sha1").update(body).digest("hex");
}

module.exports = { publicKey, privateKey, ecdh, legacyToken, checksum };
