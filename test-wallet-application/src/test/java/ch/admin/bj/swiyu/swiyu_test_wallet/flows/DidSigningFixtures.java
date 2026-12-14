package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import lombok.experimental.UtilityClass;

import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

/** Each DID and each verification method gets a fresh key, even when the algorithms match. */
@UtilityClass
class DidSigningFixtures {

    static IssuerConfig issuerIdentity(final String statusAlgorithm, final String credentialAlgorithm)
            throws NoSuchAlgorithmException {
        return IssuerConfig.createIssuerConfig(registryEntry(), keyPair(statusAlgorithm), keyPair(credentialAlgorithm));
    }

    static VerifierConfig verifierIdentity(final String algorithm) throws NoSuchAlgorithmException {
        return VerifierConfig.createVerifierConfig(registryEntry(), keyPair(algorithm), keyPair(algorithm));
    }

    private static URI registryEntry() {
        return URI.create("https://%s/api/v1/did/%s".formatted(MockServices.MOCKSERVER_HOST, UUID.randomUUID()));
    }

    private static KeyPair keyPair(final String algorithm) throws NoSuchAlgorithmException {
        return switch (algorithm) {
            case "ES256" -> KeyUtil.generateEC256KeyPair();
            case "Ed25519" -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            default -> throw new IllegalArgumentException("Unsupported signing algorithm " + algorithm);
        };
    }
}
