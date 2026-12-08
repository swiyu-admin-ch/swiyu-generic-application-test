package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;

import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.Objects;

/**
 * A trusted synthetic DID key established by the test independently of the JWT being received.
 * This is not a DID resolver or a replacement for establishing trust in a real Wallet.
 */
public record TrustedWalletSigner(String keyId, ECPublicKey publicKey) {

    public TrustedWalletSigner {
        Objects.requireNonNull(publicKey, "Trusted public key is required");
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
        if (!JWSAlgorithm.ES256.equals(header.getAlgorithm())
                || header.getType() == null || !jwtType.equals(header.getType().getType())
                || !profileVersion.equals(header.getCustomParam("profile_version"))
                || !keyId.equals(header.getKeyID())
                || !jwt.verify(new ECDSAVerifier(publicKey))) {
            throw new IllegalStateException("Signed document does not match the trusted signer or Swiss profile");
        }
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
