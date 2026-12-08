package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtParser;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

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
}
