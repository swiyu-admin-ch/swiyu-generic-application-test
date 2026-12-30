package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Proves, for every deliberate deviation of {@link ManagementAccessToken}, that it breaks exactly one requirement a Management
 * API checks, so that a refusal in an E2E test has a single possible reason.
 */
class ManagementAccessTokenTest {

    private static final String AUDIENCE = "https://issuer.example.com/management";

    private final AuthorizationServer authorizationServer = new AuthorizationServer();
    private final JWK dpopKey = DPoPSupport.generateKey(JWSAlgorithm.ES256);

    private ManagementAccessToken.Builder valid() {
        return authorizationServer.accessToken(AUDIENCE).boundTo(dpopKey);
    }

    /** The names of the requirements the token does not satisfy for the Management API {@link #AUDIENCE}. */
    private Set<String> violations(final String token) throws ParseException, JOSEException {
        final SignedJWT jwt = SignedJWT.parse(token);
        final var claims = jwt.getJWTClaimsSet();
        final Set<String> violated = new LinkedHashSet<>();
        if (!authorizationServer.publishedKey().getKeyID().equals(jwt.getHeader().getKeyID())) {
            violated.add("kid");
        }
        if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())) {
            violated.add("alg");
        } else if (!jwt.verify(new ECDSAVerifier(authorizationServer.publishedKey()))) {
            violated.add("signature");
        }
        if (!AuthorizationServer.ISSUER.equals(claims.getIssuer())) {
            violated.add("iss");
        }
        if (!List.of(AUDIENCE).equals(claims.getAudience())) {
            violated.add("aud");
        }
        final Instant now = Instant.now();
        if (!claims.getExpirationTime().toInstant().isAfter(now)
                || !claims.getExpirationTime().toInstant().isAfter(claims.getIssueTime().toInstant())) {
            violated.add("exp");
        }
        if (!Map.of("jkt", dpopKey.computeThumbprint().toString()).equals(claims.getJSONObjectClaim("cnf"))) {
            violated.add("cnf");
        }
        return violated;
    }

    @Test
    void validToken_whenBuilt_thenViolatesNothing() throws Exception {
        assertThat(violations(valid().build()))
                .isEmpty();
    }

    @Test
    void anotherAudience_whenRequested_thenOnlyAudIsViolated() throws Exception {
        assertThat(violations(authorizationServer.accessToken("https://verifier.example.com/management")
                .boundTo(dpopKey)
                .build()))
                .containsExactly("aud");
    }

    @Test
    void withIssuer_whenAnotherServer_thenOnlyIssIsViolated() throws Exception {
        assertThat(violations(valid().withIssuer("https://attacker.example.com").build()))
                .containsExactly("iss");
    }

    @Test
    void expiredAt_whenInThePast_thenOnlyExpIsViolated() throws Exception {
        final var expired = valid().expiredAt(Instant.now().minusSeconds(120)).build();

        assertThat(violations(expired))
                .containsExactly("exp");
        assertThat(SignedJWT.parse(expired).getJWTClaimsSet().getIssueTime())
                .as("the token was valid once: it is not rejected for an inconsistent iat")
                .isBefore(SignedJWT.parse(expired).getJWTClaimsSet().getExpirationTime());
    }

    @Test
    void signedByAnotherKey_whenBuilt_thenOnlyTheSignatureIsViolated() throws Exception {
        assertThat(violations(valid().signedByAnotherKey().build()))
                .containsExactly("signature");
    }

    @Test
    void signedWithHs256AndThePublicKey_whenBuilt_thenOnlyTheAlgorithmIsViolated() throws Exception {
        assertThat(violations(valid().signedWithHs256AndThePublicKey().build()))
                .containsExactly("alg");
    }

    @Test
    void unboundToken_whenNoDpopKeyIsGiven_thenHasNoConfirmation() throws Exception {
        assertThat(SignedJWT.parse(authorizationServer.accessToken(AUDIENCE).build()).getJWTClaimsSet().getClaim("cnf"))
                .isNull();
    }
}
