// Sample vulnerable Node.js cryptography and JWT configuration (fake test fixtures only).

const { generateKeyPairSync } = require("crypto");

const FAKE_TEST_SIGNING_SECRET = "FAKE-TEST-PRIVATE-KEY-DO-NOT-USE";
const FAKE_TEST_VERIFY_PUB = "FAKE-TEST-PUBLIC-KEY-DO-NOT-USE";

function createServiceKeys() {
  const rsaKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ecKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const edKeys = generateKeyPairSync("ed25519");
  return { rsaKeys, ecKeys, edKeys };
}

function signAndVerifyTokens(jwt) {
  const token = jwt.sign({ sub: "fake-user-001" }, FAKE_TEST_SIGNING_SECRET, {
    algorithm: "RS256",
  });
  return jwt.verify(token, FAKE_TEST_VERIFY_PUB, { algorithms: ["ES256"] });
}

module.exports = { createServiceKeys, signAndVerifyTokens };
