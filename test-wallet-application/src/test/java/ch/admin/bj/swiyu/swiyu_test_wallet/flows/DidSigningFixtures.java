package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import lombok.experimental.UtilityClass;
import org.mockserver.model.HttpRequest;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.mockserver.model.HttpRequest.request;

/** Each DID and each verification method gets a fresh key, even when the algorithms match. */
@UtilityClass
class DidSigningFixtures {

    static void skipEd25519RequestObjectSigning(final String algorithm) {
        assumeFalse("Ed25519".equals(algorithm),
                "The Generic Verifier sets the Request Object JWS algorithm to ES256 for an Ed25519 signing key");
    }

    static IssuerConfig issuerIdentity(final String statusAlgorithm, final String credentialAlgorithm)
            throws NoSuchAlgorithmException {
        return IssuerConfig.createIssuerConfig(registryEntry(), keyPair(statusAlgorithm), keyPair(credentialAlgorithm));
    }

    static VerifierConfig verifierIdentity(final String algorithm) throws NoSuchAlgorithmException {
        return VerifierConfig.createVerifierConfig(registryEntry(), keyPair(algorithm), keyPair(algorithm));
    }

    static URI registryEntry() {
        return URI.create("https://%s/api/v1/did/%s".formatted(MockServices.MOCKSERVER_HOST, UUID.randomUUID()));
    }

    static KeyPair keyPair(final String algorithm) throws NoSuchAlgorithmException {
        return switch (algorithm) {
            case "ES256" -> KeyUtil.generateEC256KeyPair();
            case "Ed25519" -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            default -> throw new IllegalArgumentException("Unsupported signing algorithm " + algorithm);
        };
    }

    static HttpRequest statusUpload(final String uri) {
        final String path = URI.create(uri).getPath();
        final String id = path.substring(path.lastIndexOf('/') + 1).replaceFirst("\\.jwt$", "");
        return request().withMethod("PUT")
                .withPath("/api/v[12]/status/business-entities/[^/]+/status-list-entries/" + Pattern.quote(id));
    }

    static String compactJwt(final HttpRequest publication) {
        final String body = publication.getBodyAsString();
        return body.contains(".") ? body : new String(Base64.getDecoder().decode(body), StandardCharsets.UTF_8);
    }
}
