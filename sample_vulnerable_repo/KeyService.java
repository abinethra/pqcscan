// Sample vulnerable Java JCA service (fake test fixtures only).

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public class KeyService {
    public void initClassicalCrypto() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Signature rsaSig = Signature.getInstance("SHA256withRSA");
        KeyAgreement ecdh = KeyAgreement.getInstance("ECDH");
    }
}
