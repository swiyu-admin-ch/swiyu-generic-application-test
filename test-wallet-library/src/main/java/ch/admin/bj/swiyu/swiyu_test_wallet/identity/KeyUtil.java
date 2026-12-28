package ch.admin.bj.swiyu.swiyu_test_wallet.identity;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import lombok.experimental.UtilityClass;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.IOException;
import java.io.StringWriter;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;

@UtilityClass
public class KeyUtil {

    public static KeyPair generateEC256KeyPair() {

        final KeyPairGenerator keyPairGenerator;
        try {
            keyPairGenerator = KeyPairGenerator.getInstance("EC", BouncyCastleProviderSingleton.getInstance());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException(e);
        }

        keyPairGenerator.initialize(256);
        return keyPairGenerator.generateKeyPair();
    }

    public static String getPrivateKeyPem(KeyPair keyPair) {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(keyPair); // CAUTION The whole key pair is expected to be written here, not only the private key
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }

        return stringWriter.toString();
    }

    /**
     * Converts P-256 or Ed25519 public verification material to a JWK for DID documents.
     *
     * @throws IllegalArgumentException if the public key is not P-256 or Ed25519
     */
    public static JWK createPublicJwk(final PublicKey publicKey) {
        if (publicKey instanceof ECPublicKey ecKey && Curve.P_256.equals(Curve.forECParameterSpec(ecKey.getParams()))) {
            return new ECKey.Builder(Curve.P_256, ecKey).algorithm(JWSAlgorithm.ES256).build();
        }

        final byte[] encoded = publicKey.getEncoded();
        if (encoded != null && "X.509".equals(publicKey.getFormat())) {
            final var keyInfo = SubjectPublicKeyInfo.getInstance(encoded);
            if (EdECObjectIdentifiers.id_Ed25519.equals(keyInfo.getAlgorithm().getAlgorithm())) {
                return new OctetKeyPair.Builder(Curve.Ed25519, Base64URL.encode(keyInfo.getPublicKeyData().getBytes()))
                        .algorithm(JWSAlgorithm.Ed25519)
                        .build();
            }
        }
        throw new IllegalArgumentException("Unsupported public signing key: " + publicKey.getAlgorithm());
    }

    public static JWK createJWKFromKeyPair(KeyPair keyPair) {
        return new ECKey.Builder(Curve.P_256, (ECPublicKey) keyPair.getPublic())
                .privateKey((ECPrivateKey) keyPair.getPrivate())
                .build();
    }
}
