package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.IssuerMetadata;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HeldCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.google.gson.JsonObject;
import java.util.List;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;

class HeldCredentialTest {

    private WalletBatchEntry entry;
    private TestSdJwtVc issued;

    @BeforeEach
    void setUp() {
        entry = new WalletBatchEntry(new Wallet(RestClient.create(), null, null));
        entry.generateHolderKeys(2);
        issued = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(1));
        entry.addIssuedCredential(TestSdJwtVc.issueFor(entry.getHolderPublicKeys().get(0)).serialized());
        entry.addIssuedCredential(issued.serialized());
    }

    @Test
    void heldCredentials_whenABatchWasIssued_thenEachCredentialIsPairedWithItsOwnHolderKey() {
        assertThat(entry.heldCredentials())
                .hasSize(2);
        final HeldCredential second = entry.heldCredential(1);
        assertThat(second.sdJwt())
                .isEqualTo(issued.serialized());
        assertThat(second.holderPublicKey())
                .isEqualTo(entry.getHolderPublicKeys().get(1));
        assertThat(second.holderKey())
                .isEqualTo(entry.getHolderKeyPairs().get(1));
    }

    @Test
    void present_whenCalled_thenTheKeyBindingJwtIsSignedWithThatCredentialsKey() throws Exception {
        final HeldCredential second = entry.heldCredential(1);

        final String presentation = second.present("decentralized_identifier:did:tdw:example:verifier", "nonce-1");

        assertThat(presentation)
                .startsWith(issued.serialized());
        final SignedJWT keyBinding = SignedJWT.parse(presentation.substring(issued.serialized().length()));
        assertThat(keyBinding.verify(new com.nimbusds.jose.crypto.ECDSAVerifier(second.holderPublicKey())))
                .isTrue();
    }
    @Test
    void heldCredentials_whenOrderDiffersAndAnotherProofBatchIsGenerated_thenOriginalBindingsArePreserved() {
        final var firstBatchKeys = List.copyOf(entry.getHolderKeyPairs());
        final var firstBatchPublicKeys = List.copyOf(entry.getHolderPublicKeys());
        final var first = TestSdJwtVc.issueFor(firstBatchPublicKeys.get(0)).serialized();
        final var second = TestSdJwtVc.issueFor(firstBatchPublicKeys.get(1)).serialized();
        entry.clearIssuedCredentials();
        entry.addIssuedCredential(second);
        entry.addIssuedCredential(first);

        entry.generateHolderKeys(1);
        final var renewed = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst()).serialized();
        entry.addIssuedCredential(renewed);

        assertThat(entry.heldCredentials())
                .extracting(HeldCredential::holderKey)
                .containsExactly(firstBatchKeys.get(1), firstBatchKeys.get(0), entry.getHolderKeyPairs().getFirst());
        assertThat(entry.getIssuedCredentials())
                .containsExactly(second, first, renewed);
    }

    @Test
    void holderKeys_whenMetadataDoesNotAdvertiseBatchIssuance_thenWalletGeneratesOneKey() {
        entry.setIssuerMetadata(new IssuerMetadata());
        entry.generateHolderKeys();

        assertThat(entry.getHolderKeyPairs())
                .hasSize(1);
        assertThat(entry.getHolderPublicKeys())
                .hasSize(1);
    }
    @Test
    void collectedCredential_whenIssuedWithTrustedKeyAndAdvertisedVct_thenWalletStoresItsBinding() throws Exception {
        final var wallet = entry.getWallet();
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID,
                issued.issuerPublicKey().toECPublicKey()));
        final var configuration = new JsonObject();
        configuration.addProperty("vct", TestSdJwtVc.VCT);
        entry.setCredentialConfigurationSupported(configuration);
        entry.clearIssuedCredentials();

        entry.storeReceivedCredential(issued.serialized());

        assertThat(entry.heldCredentials())
                .containsExactly(new HeldCredential(issued.serialized(), entry.getHolderKeyPairs().get(1),
                        entry.getHolderPublicKeys().get(1)));
    }
}
