package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.SignedJWT;

import java.security.PublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.Objects;

/**
 * A trusted synthetic DID key established by the test independently of the JWT being received.
 * The expected signing algorithm is bound to the trusted P-256 or Ed25519 key, not chosen by the incoming JWT.
 * This is not a DID resolver or a replacement for establishing trust in a real Wallet.
 */
public record TrustedWalletSigner(String keyId, JWK publicKey) {

    public TrustedWalletSigner(final String keyId, final PublicKey publicKey) {
        this(keyId, KeyUtil.createPublicJwk(publicKey));
    }

    public TrustedWalletSigner {
        Objects.requireNonNull(publicKey, "Trusted public key is required");
        if (!(publicKey instanceof ECKey ec && Curve.P_256.equals(ec.getCurve()))
                && !(publicKey instanceof OctetKeyPair okp && Curve.Ed25519.equals(okp.getCurve()))) {
            throw new IllegalArgumentException("Only trusted P-256 and Ed25519 signing keys are supported");
        }
        publicKey = publicKey.toPublicJWK();
        if (keyId == null || !keyId.startsWith("did:") || keyId.indexOf('#') <= 4
                || keyId.indexOf('#') != keyId.lastIndexOf('#') || keyId.endsWith("#")) {
            throw new IllegalArgumentException("An absolute DID key identifier is required");
        }
    }

    public String did() {
        return keyId.substring(0, keyId.indexOf('#'));
    }

    /** Verifies a signed protocol document that is intended for immediate use. */
    public SignedJWT verify(String compactJwt, String jwtType, String profileVersion) {
        final var jwt = verifySignature(compactJwt, jwtType, profileVersion);
        try {
            validateValidity(jwt);
            return jwt;
        } catch (ParseException e) {
            throw new IllegalStateException("Cannot read signed document validity", e);
        }
    }

    /** Verifies signature and Swiss header independently of the document's current validity period. */
    public SignedJWT verifySignature(String compactJwt, String jwtType, String profileVersion) {
        try {
            final var jwt = SignedJWT.parse(compactJwt);
            validateSignature(jwt, jwtType, profileVersion);
            return jwt;
        } catch (ParseException | JOSEException e) {
            throw new IllegalStateException("Cannot verify signed document", e);
        }
    }

    private void validateSignature(SignedJWT jwt, String jwtType, String profileVersion) throws JOSEException {
        final var header = jwt.getHeader();
        if (!matchesAlgorithm(header.getAlgorithm())
                || header.getType() == null || !jwtType.equals(header.getType().getType())
                || !profileVersion.equals(header.getCustomParam("profile_version"))
                || !keyId.equals(header.getKeyID())
                || !jwt.verify(signatureVerifier())
                || !JdkSignature.verifies(jwt, publicKey)) {
            throw new IllegalStateException("Signed document does not match the trusted signer or Swiss profile");
        }
    }

    private boolean matchesAlgorithm(JWSAlgorithm actual) {
        final var expected = publicKey instanceof ECKey ? JWSAlgorithm.ES256 : JWSAlgorithm.Ed25519;
        return expected.equals(actual) && (publicKey.getAlgorithm() == null || publicKey.getAlgorithm().equals(actual));
    }

    private JWSVerifier signatureVerifier() throws JOSEException {
        return publicKey instanceof ECKey ec
                ? new ECDSAVerifier(ec)
                : new Ed25519Verifier(publicKey.toOctetKeyPair());
    }

    private static void validateValidity(SignedJWT jwt) throws ParseException {
        final var claims = jwt.getJWTClaimsSet();
        final var now = Instant.now();
        if ((claims.getExpirationTime() != null && !claims.getExpirationTime().toInstant().isAfter(now))
                || (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().toInstant().isAfter(now))) {
            throw new IllegalStateException("Signed document is outside its validity period");
        }
    }
}
