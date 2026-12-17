package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlQueryDto;
import ch.admin.bj.swiyu.gen.verifier.model.OpenIdClientMetadataVpFormatSdJwt;
import ch.admin.bj.swiyu.gen.verifier.model.OpenIdClientMetadataVpFormatsSupported;
import ch.admin.bj.swiyu.gen.verifier.model.OpenidClientMetadataDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtParser;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.google.gson.JsonParser;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WalletCredentialSelectionTest {

    @Test
    void presentation_whenInventoryContainsMultipleTypesIssuersAndLifetimes_thenWalletSelectsMatchingCredential() throws Exception {
        final var wallet = new Wallet(RestClient.create(), null, null);
        final var entry = wallet.createWalletBatchEntry();
        entry.generateHolderKeys(4);
        final var now = Instant.now();
        final var expired = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(3),
                TestSdJwtVc.ISSUER_DID, TestSdJwtVc.VCT, now.minusSeconds(7200), now.minusSeconds(3600));
        final var differentType = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(0),
                TestSdJwtVc.ISSUER_DID, "https://example.com/other-vct");
        final var otherIssuer = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(1),
                "did:example:another-issuer", TestSdJwtVc.VCT);
        final var matching = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(2));
        entry.addIssuedCredential(expired.serialized());
        entry.addIssuedCredential(differentType.serialized());
        entry.addIssuedCredential(otherIssuer.serialized());
        entry.addIssuedCredential(matching.serialized());
        final var request = new VerifiedVerificationRequest(new RequestObject()
                .clientId("decentralized_identifier:did:example:verifier").nonce("request-nonce"),
                new ObjectMapper().readTree("""
                        {"credentials":[{"id":"sample","format":"dc+sd-jwt",
                          "meta":{"vct_values":["https://example.com/vct"]},
                          "trusted_authorities":[{"type":"did","values":["did:example:issuer"]}],
                          "claims":[{"id":"name","path":["name"]},
                                    {"id":"nationality","path":["nationalities",null],"values":["CH"]}]}]}
                        """));

        final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());

        assertThat(presentation)
                .startsWith(matching.issuerSignedJwt() + "~");
        assertThat(SdJwtParser.rawDisclosures(presentation))
                .containsExactly(matching.nameDisclosure(), matching.nationalitiesDisclosure(), matching.chDisclosure());
        assertThat(SdJwtParser.keyBindingJwt(matching.serialized()))
                .isEmpty();
        final var binding = SignedJWT.parse(SdJwtParser.keyBindingJwt(presentation).orElseThrow());
        assertThat(binding.verify(new ECDSAVerifier(entry.getHolderPublicKeys().get(2))))
                .isTrue();
        SdJwtAssert.assertThat(presentation)
                .hasKeyBindingAudience(request.request().getClientId());
    }

    @Test
    void presentation_whenFirstClaimSetCannotBeSatisfied_thenWalletUsesFirstAvailableAlternative() {
        final var wallet = new Wallet(RestClient.create(), null, null);
        final var entry = wallet.createWalletBatchEntry();
        entry.generateHolderKeys(1);
        final var credential = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst());
        entry.addIssuedCredential(credential.serialized());
        final var request = new VerifiedVerificationRequest(new RequestObject()
                .clientId("decentralized_identifier:did:example:verifier").nonce("request-nonce"),
                new ObjectMapper().readTree("""
                        {"credentials":[{"id":"sample","format":"dc+sd-jwt",
                          "meta":{"vct_values":["https://example.com/vct"]},
                          "claims":[{"id":"nickname","path":["nickname"]},
                                    {"id":"name","path":["name"]},{"id":"address","path":["address","locality"]}],
                          "claim_sets":[["nickname"],["name"],["address"]]}]}
                        """));

        final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());

        assertThat(SdJwtParser.rawDisclosures(presentation))
                .containsExactly(credential.nameDisclosure());
    }

    @Test
    void presentation_whenOnlySecondIssuerAlgorithmMatches_thenSelectsItWithIndependentHolderAlgorithm() throws Exception {
        // Given
        final var wallet = new Wallet(RestClient.create(), null, null);
        final var entry = wallet.createWalletBatchEntry();
        entry.generateHolderKeys(1);
        final var first = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst());
        final var issuer = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var second = SdJwtCredential.parse(first.serialized()).resign().signedWithEd25519(issuer).build();
        entry.addIssuedCredential(first.serialized());
        entry.addIssuedCredential(second.serialize());
        final var request = requestWithAlgorithms(List.of("Ed25519"), List.of("ES256"));

        // When
        final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());

        // Then
        assertThat(presentation)
                .startsWith(second.issuerSignedJwt() + "~");
        final var binding = SignedJWT.parse(SdJwtParser.keyBindingJwt(presentation).orElseThrow());
        assertThat(binding.getHeader().getAlgorithm().getName())
                .isEqualTo("ES256");
        assertThat(binding.verify(new ECDSAVerifier(entry.getHolderPublicKeys().getFirst())))
                .isTrue();
        assertThatThrownBy(() -> entry.createPresentationForSdJwtIndex(0, request.request()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("sd-jwt_alg_values");
    }

    @ParameterizedTest
    @CsvSource({
            "ES256,Ed25519,sd-jwt_alg_values",
            "Ed25519,ES256,kb-jwt_alg_values"
    })
    void presentation_whenVerifierRequiresEs256ForOneSignature_thenRejectsEd25519ForThatRole(
            String issuerAlgorithm, String holderAlgorithm, String field) throws Exception {
        // Given
        final var builder = RestClient.builder();
        final var server = MockRestServiceServer.bindTo(builder).build();
        final var wallet = new Wallet(builder.build(), null, new ServiceLocationContext("localhost", "8443"));
        final var entry = wallet.createWalletBatchEntry();
        final var holder = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var issuer = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var credential = SdJwtCredential.parse(TestSdJwtVc.issueFor(holder.toPublicJWK()).serialized())
                .resign().signedWithEd25519(issuer).build();
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, issuer.toPublicJWK()));
        entry.setCredentialConfigurationSupported(JsonParser.parseString("""
                {"vct":"https://example.com/vct","credential_signing_alg_values_supported":["Ed25519"],
                 "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["Ed25519"]}}}
                """).getAsJsonObject());
        entry.setProofsFromJwt(List.of(JwtProof.ed25519("https://issuer.example", "nonce", holder)));
        entry.serializeRequestProofs();
        entry.storeReceivedCredential(credential.serialize());
        final var compatible = requestWithAlgorithms(List.of("Ed25519"), List.of("Ed25519"));
        final var presentation = wallet.createMatchingPresentation(compatible, entry.heldCredentials());
        final var binding = SignedJWT.parse(SdJwtParser.keyBindingJwt(presentation).orElseThrow());
        assertThat(JdkSignature.verifies(binding, holder.toPublicJWK()))
                .isTrue();

        // When / Then
        final var restricted = requestWithAlgorithms(List.of(issuerAlgorithm), List.of(holderAlgorithm));
        assertThatThrownBy(() -> wallet.createMatchingPresentation(restricted, entry.heldCredentials()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field)
                .hasMessageContaining("Ed25519")
                .hasMessageContaining("[ES256]");
        assertThatThrownBy(() -> entry.createPresentationForSdJwtIndex(0, restricted.request()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        assertThatThrownBy(() -> entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, restricted.request()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        assertThatThrownBy(() -> wallet.respondToVerification(restricted.request(), presentation))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        assertThatThrownBy(() -> wallet.respondToVerifiedRequest(restricted, presentation))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        assertThat(entry.getIssuedCredentials())
                .containsExactly(credential.serialize());
        server.verify();
    }

    @Test
    void presentation_whenHolderAlgorithmIsNotAdvertised_thenRejectsAutomaticAndSelectivePresentation() {
        // Given
        final var wallet = new Wallet(RestClient.create(), null, null);
        final var entry = wallet.createWalletBatchEntry();
        entry.generateHolderKeys(1);
        entry.addIssuedCredential(TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst()).serialized());
        final var request = requestWithAlgorithms(null, List.of("Ed25519"));

        // When / Then
        assertThatThrownBy(() -> wallet.createMatchingPresentation(request, entry.heldCredentials()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("kb-jwt_alg_values")
                .hasMessageContaining("ES256");
        assertThatThrownBy(() -> entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request.request()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("kb-jwt_alg_values");
    }

    private static VerifiedVerificationRequest requestWithAlgorithms(List<String> issuer, List<String> holder) {
        final var format = new OpenIdClientMetadataVpFormatSdJwt().sdJwtAlgValues(issuer).kbJwtAlgValues(holder);
        final var metadata = new OpenidClientMetadataDto()
                .vpFormatsSupported(new OpenIdClientMetadataVpFormatsSupported().dcPlusSdJwt(format));
        final var mapper = new ObjectMapper();
        final var query = mapper.readTree("""
                {"credentials":[{"id":"sample","format":"dc+sd-jwt",
                  "meta":{"vct_values":["https://example.com/vct"]},
                  "claims":[{"id":"name","path":["name"]}]}]}
                """);
        final var request = new RequestObject().clientId("decentralized_identifier:did:example:verifier")
                .nonce("request-nonce").clientMetadata(metadata)
                .responseUri("https://verifier.example/response")
                .dcqlQuery(mapper.treeToValue(query, DcqlQueryDto.class));
        return new VerifiedVerificationRequest(request, query);
    }
}
