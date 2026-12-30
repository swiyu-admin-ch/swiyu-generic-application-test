package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

/**
 * An access token of the simulated {@link AuthorizationServer} for a Management API, valid by default.
 *
 * <p>Out of the box the token is an ES256 JWT signed with the published key of the Authorization Server, with {@code iss},
 * {@code aud}, {@code sub}, {@code iat}, {@code exp}, and {@code jti}. {@link Builder#boundTo} adds the confirmation of a
 * DPoP key ({@code cnf.jkt}, RFC 9449 §6.1).
 *
 * <p>Every method under "Deliberate deviations" breaks exactly one requirement and leaves the others satisfied.
 */
public final class ManagementAccessToken {

    // Long enough for a whole test suite: the containers of a variant are shared by several test classes.
    private static final Duration LIFETIME = Duration.ofHours(2);

    private ManagementAccessToken() {
    }

    /** Creates a builder for an access token signed with the published key of the Authorization Server. */
    public static Builder builder(final ECKey publishedKey, final String audience) {
        return new Builder(publishedKey, audience);
    }

    public static final class Builder {

        private final ECKey publishedKey;
        private final String audience;
        private String issuer = AuthorizationServer.ISSUER;
        private Instant issuedAt = Instant.now();
        private Instant expiresAt = issuedAt.plus(LIFETIME);
        private JWK dpopKey;
        private JWSAlgorithm algorithm = JWSAlgorithm.ES256;
        private ECKey signingKey;

        Builder(final ECKey publishedKey, final String audience) {
            this.publishedKey = publishedKey;
            this.signingKey = publishedKey;
            this.audience = audience;
        }

        /** Binds the token to this DPoP key: only its holder can use the token (RFC 9449 §6.1). */
        public Builder boundTo(final JWK dpopKey) {
            this.dpopKey = dpopKey;
            return this;
        }

        // ---- Deliberate deviations: each breaks one requirement ----

        /** {@code iss} is another Authorization Server than the trusted one (RFC 7519 §4.1.1). */
        public Builder withIssuer(final String otherIssuer) {
            this.issuer = otherIssuer;
            return this;
        }

        /** {@code exp} is at this instant in the past (RFC 7519 §4.1.4). */
        public Builder expiredAt(final Instant instant) {
            this.issuedAt = instant.minus(LIFETIME);
            this.expiresAt = instant;
            return this;
        }

        /** The signature is made with an unpublished key, under the {@code kid} of the published one (RFC 8725 §2.1). */
        public Builder signedByAnotherKey() {
            this.signingKey = AuthorizationServer.generateKey();
            return this;
        }

        /** The token is an HS256 MAC keyed with the published public key, an algorithm confusion (RFC 8725 §2.1). */
        public Builder signedWithHs256AndThePublicKey() {
            this.algorithm = JWSAlgorithm.HS256;
            return this;
        }

        public String build() {
            try {
                final JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                        .issuer(issuer)
                        .audience(audience)
                        .subject("business-system")
                        .issueTime(Date.from(issuedAt))
                        .expirationTime(Date.from(expiresAt))
                        .jwtID(UUID.randomUUID().toString());
                if (dpopKey != null) {
                    claims.claim("cnf", Map.of("jkt", dpopKey.computeThumbprint().toString()));
                }
                final JWSHeader header = new JWSHeader.Builder(algorithm)
                        .type(JOSEObjectType.JWT)
                        .keyID(publishedKey.getKeyID())
                        .build();
                final SignedJWT token = new SignedJWT(header, claims.build());
                token.sign(signer());
                return token.serialize();
            } catch (JOSEException e) {
                throw new IllegalStateException("Cannot create the Management API access token", e);
            }
        }

        private JWSSigner signer() throws JOSEException {
            return JWSAlgorithm.HS256.equals(algorithm)
                    ? new MACSigner(publishedKey.toPublicJWK().toJSONString().getBytes(StandardCharsets.UTF_8))
                    : new ECDSASigner(signingKey);
        }
    }
}
