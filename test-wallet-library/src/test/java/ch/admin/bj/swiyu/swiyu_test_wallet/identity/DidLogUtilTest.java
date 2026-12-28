package ch.admin.bj.swiyu.swiyu_test_wallet.identity;

import ch.admin.eid.didresolver.Did;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.createPublicJwk;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.generateEC256KeyPair;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DidLogUtilTest {

    @ParameterizedTest(name = "authentication={0}, assertion={1}")
    @CsvSource({"ES256, ES256", "ES256, Ed25519", "Ed25519, ES256", "Ed25519, Ed25519"})
    void didLog_whenApplicationKeyAlgorithmsVary_thenBothPublicKeysArePublishedAndResolved(
            final String authenticationAlgorithm, final String assertionAlgorithm) throws Exception {
        final JWK authentication = publicJwk(authenticationAlgorithm);
        final JWK assertion = publicJwk(assertionAlgorithm);
        final URI entry = URI.create("https://mockserver:1080/api/v1/did/" + UUID.randomUUID());

        final String didLog = DidLogUtil.createDidLog(authentication, assertion, entry);
        final String did = DidLogUtil.getDidFromDidLog(didLog);
        final var log = JsonParser.parseString(didLog).getAsJsonObject();
        final var document = log.getAsJsonObject("state");
        final String authenticationKid = did + "#auth-key-01";
        final String assertionKid = did + "#assert-key-01";

        assertThat(did)
                .startsWith("did:webvh:");
        assertThat(document.get("id").getAsString())
                .isEqualTo(did);
        assertThat(document.getAsJsonArray("authentication").get(0).getAsString())
                .isEqualTo(authenticationKid);
        assertThat(document.getAsJsonArray("assertionMethod").get(0).getAsString())
                .isEqualTo(assertionKid);
        assertThat(document.getAsJsonArray("verificationMethod"))
                .hasSize(2);

        final var authenticationMethod = verificationMethod(document, authenticationKid);
        final var assertionMethod = verificationMethod(document, assertionKid);
        assertThat(authenticationMethod.get("controller").getAsString())
                .isEqualTo(did);
        assertThat(assertionMethod.get("controller").getAsString())
                .isEqualTo(did);
        final var publishedAuthentication = JWK.parse(authenticationMethod.getAsJsonObject("publicKeyJwk").toString());
        final var publishedAssertion = JWK.parse(assertionMethod.getAsJsonObject("publicKeyJwk").toString());
        assertThat(publishedAuthentication.isPrivate())
                .isFalse();
        assertThat(publishedAssertion.isPrivate())
                .isFalse();
        assertThat(publishedAuthentication.computeThumbprint())
                .isEqualTo(authentication.computeThumbprint());
        assertThat(publishedAssertion.computeThumbprint())
                .isEqualTo(assertion.computeThumbprint());

        // Swiss anchor profile: the DID log proof is independent of the application verification methods.
        final var proof = log.getAsJsonArray("proof").get(0).getAsJsonObject();
        assertThat(proof.get("cryptosuite").getAsString())
                .isEqualTo("eddsa-jcs-2022");
        assertThat(proof.get("verificationMethod").getAsString())
                .startsWith("did:key:");

        try (var resolver = new Did(did); var resolved = resolver.resolve(didLog)) {
            assertThat(resolved.getId())
                    .isEqualTo(did);
            assertThat(resolved.getDeactivated())
                    .isFalse();
            final var resolvedAuthentication = resolved.getKeyByMethodId(authenticationKid);
            final var resolvedAssertion = resolved.getKeyByMethodId(assertionKid);
            assertThat(resolvedAuthentication.getAlg())
                    .isEqualTo(authenticationAlgorithm);
            assertThat(resolvedAssertion.getAlg())
                    .isEqualTo(assertionAlgorithm);
            assertThat(resolvedAuthentication.getKty())
                    .isEqualTo(authentication.toJSONObject().get("kty"));
            assertThat(resolvedAuthentication.getCrv())
                    .isEqualTo(authentication.toJSONObject().get("crv"));
            assertThat(resolvedAuthentication.getX())
                    .isEqualTo(authentication.toJSONObject().get("x"));
            assertThat(resolvedAuthentication.getY())
                    .isEqualTo(authentication.toJSONObject().get("y"));
            assertThat(resolvedAssertion.getKty())
                    .isEqualTo(assertion.toJSONObject().get("kty"));
            assertThat(resolvedAssertion.getCrv())
                    .isEqualTo(assertion.toJSONObject().get("crv"));
            assertThat(resolvedAssertion.getX())
                    .isEqualTo(assertion.toJSONObject().get("x"));
            assertThat(resolvedAssertion.getY())
                    .isEqualTo(assertion.toJSONObject().get("y"));
        }
    }

    @ParameterizedTest(name = "ttl={0}")
    @ValueSource(ints = {0, 1, 42, 3600, Integer.MAX_VALUE})
    void didLog_whenTtlIsAdvertised_thenResolverReturnsTheSameTtlParameter(final int ttlSeconds) throws Exception {
        final JWK authentication = createPublicJwk(generateEC256KeyPair().getPublic());
        final JWK assertion = createPublicJwk(generateEC256KeyPair().getPublic());
        final URI entry = URI.create("https://mockserver:1080/api/v1/did/" + UUID.randomUUID());

        final String didLog = DidLogUtil.createDidLog(authentication, assertion, entry, ttlSeconds);
        final String did = DidLogUtil.getDidFromDidLog(didLog);

        try (var resolver = new Did(did); var resolved = resolver.resolveAll(didLog)) {
            assertThat(resolved.getDidDoc().getId())
                    .isEqualTo(did);
            assertThat(resolved.getDidMethodParameters())
                    .containsKey("ttl");
            assertThat(resolved.getDidMethodParameters().get("ttl").getI64Value())
                    .isEqualTo((long) ttlSeconds);
            assertThat(resolved.getDidMethodParameters().get("ttl").getName())
                    .isEqualTo("ttl");
        }
    }

    @Test
    void didLog_whenTtlIsOmitted_thenResolverUsesTheDefaultTtl() throws Exception {
        final JWK authentication = createPublicJwk(generateEC256KeyPair().getPublic());
        final JWK assertion = createPublicJwk(generateEC256KeyPair().getPublic());
        final URI entry = URI.create("https://mockserver:1080/api/v1/did/" + UUID.randomUUID());

        final String didLog = DidLogUtil.createDidLog(authentication, assertion, entry);
        final String did = DidLogUtil.getDidFromDidLog(didLog);
        final var parameters = JsonParser.parseString(didLog).getAsJsonObject().getAsJsonObject("parameters");

        assertThat(parameters.has("ttl"))
                .as("The default log must omit the ttl parameter so the specification default applies")
                .isFalse();
        try (var resolver = new Did(did); var resolved = resolver.resolveAll(didLog)) {
            assertThat(resolved.getDidMethodParameters().get("ttl").getI64Value())
                    .isEqualTo(3600L);
        }
    }

    @ParameterizedTest(name = "ttl={0}")
    @ValueSource(ints = {-1, Integer.MIN_VALUE})
    void didLog_whenTtlIsNegative_thenRejected(final int ttlSeconds) {
        final JWK authentication = createPublicJwk(generateEC256KeyPair().getPublic());
        final JWK assertion = createPublicJwk(generateEC256KeyPair().getPublic());
        final URI entry = URI.create("https://mockserver:1080/api/v1/did/" + UUID.randomUUID());

        assertThatThrownBy(() -> DidLogUtil.createDidLog(authentication, assertion, entry, ttlSeconds))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("ttlSeconds must not be negative");
    }

    private static JsonObject verificationMethod(final JsonObject document, final String keyId) {
        return document.getAsJsonArray("verificationMethod").asList().stream()
                .map(JsonElement::getAsJsonObject)
                .filter(method -> keyId.equals(method.get("id").getAsString()))
                .findFirst()
                .orElseThrow();
    }

    private static JWK publicJwk(final String algorithm) throws NoSuchAlgorithmException {
        final var pair = switch (algorithm) {
            case "ES256" -> KeyUtil.generateEC256KeyPair();
            case "Ed25519" -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            default -> throw new IllegalArgumentException("Unsupported test algorithm: " + algorithm);
        };
        return KeyUtil.createPublicJwk(pair.getPublic());
    }
}
