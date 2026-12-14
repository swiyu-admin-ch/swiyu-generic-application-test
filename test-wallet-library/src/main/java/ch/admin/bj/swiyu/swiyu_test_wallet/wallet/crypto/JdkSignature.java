package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;

/** A second signature check with SunEC on the original JWS input and a key supplied by the caller. */
public final class JdkSignature {

    private JdkSignature() {
    }

    public static boolean verifies(final SignedJWT jwt, final JWK trustedKey) {
        try {
            final Signature signature;
            final PublicKey key;
            final var algorithm = jwt.getHeader().getAlgorithm();
            if (trustedKey instanceof ECKey ec && Curve.P_256.equals(ec.getCurve())
                    && JWSAlgorithm.ES256.equals(algorithm)) {
                signature = Signature.getInstance("SHA256withECDSAinP1363Format", "SunEC");
                key = ec.toECPublicKey();
            } else if (trustedKey instanceof OctetKeyPair ed && Curve.Ed25519.equals(ed.getCurve())
                    && JWSAlgorithm.Ed25519.equals(algorithm)) {
                signature = Signature.getInstance("Ed25519", "SunEC");
                key = ed25519PublicKey(ed);
            } else {
                return false;
            }
            signature.initVerify(key);
            signature.update(jwt.getSigningInput());
            return validSignature(signature, jwt);
        } catch (GeneralSecurityException | JOSEException | IOException e) {
            throw new IllegalStateException("Cannot verify the JWS with SunEC", e);
        }
    }

    private static boolean validSignature(final Signature signature, final SignedJWT jwt) {
        try {
            return signature.verify(jwt.getSignature().decode());
        } catch (SignatureException invalidSignature) {
            return false;
        }
    }

    private static PublicKey ed25519PublicKey(final OctetKeyPair ed) throws GeneralSecurityException, IOException {
        final var info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
                ed.getX().decode());
        return KeyFactory.getInstance("Ed25519", "SunEC")
                .generatePublic(new X509EncodedKeySpec(info.getEncoded()));
    }
}
