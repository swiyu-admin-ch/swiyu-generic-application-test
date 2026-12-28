package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.IssuerMetadata;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HeldCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HolderKey;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.google.gson.JsonObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
                .isEqualTo(new HolderKey.P256(entry.getHolderKeyPairs().get(1), entry.getHolderPublicKeys().get(1)));
    }

    @Test
    void present_whenCalled_thenTheKeyBindingJwtIsSignedWithThatCredentialsKey() throws Exception {
        final HeldCredential second = entry.heldCredential(1);

        final String presentation = second.present("decentralized_identifier:did:tdw:example:verifier", "nonce-1");

        assertThat(presentation)
                .startsWith(issued.serialized());
        final SignedJWT keyBinding = SignedJWT.parse(presentation.substring(issued.serialized().length()));
        assertThat(keyBinding.verify(new com.nimbusds.jose.crypto.ECDSAVerifier(second.holderPublicKey().toECKey())))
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
                .containsExactly(
                        new HolderKey.P256(firstBatchKeys.get(1), firstBatchPublicKeys.get(1)),
                        new HolderKey.P256(firstBatchKeys.get(0), firstBatchPublicKeys.get(0)),
                        new HolderKey.P256(entry.getHolderKeyPairs().getFirst(), entry.getHolderPublicKeys().getFirst()));
        assertThat(entry.getIssuedCredentials())
                .containsExactly(second, first, renewed);
    }

    @Test
    void collectedCredential_whenBoundToSecondEd25519Proof_thenPresentationRetainsThatKey() throws Exception {
        final var first = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var second = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        entry.setProofsFromJwt(List.of(JwtProof.ed25519(TestSdJwtVc.ISSUER_DID, "nonce", first),
                JwtProof.ed25519(TestSdJwtVc.ISSUER_DID, "nonce", second)));
        final var credential = TestSdJwtVc.issueFor(second.toPublicJWK());
        prepareStrictCollection(credential);

        entry.storeReceivedCredential(credential.serialized());
        entry.generateHolderKeys(1);

        final var presentation = entry.heldCredential(0).present("client", "presentation-nonce");
        assertThat(presentation)
                .startsWith(credential.serialized());
        final var binding = SignedJWT.parse(presentation.substring(credential.serialized().length()));
        assertThat(binding.getHeader().getAlgorithm())
                .isEqualTo(JWSAlgorithm.Ed25519);
        assertThat(binding.verify(new Ed25519Verifier(second.toPublicJWK())))
                .isTrue();
    }

    @Test
    void collectedCredential_whenEd25519KeyWasNotProven_thenStrictCollectionRejectsIt() throws Exception {
        final var holder = new OctetKeyPairGenerator(Curve.Ed25519).keyID("shared-id").generate();
        final var other = new OctetKeyPairGenerator(Curve.Ed25519).keyID("shared-id").generate();
        entry.setProofsFromJwt(List.of(JwtProof.ed25519(TestSdJwtVc.ISSUER_DID, "nonce", holder)));
        final var credential = TestSdJwtVc.issueFor(other.toPublicJWK());
        prepareStrictCollection(credential);

        assertThatThrownBy(() -> entry.storeReceivedCredential(credential.serialized()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("holder key");
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
    }

    @Test
    void collectedCredential_whenEd25519ProofReplacesGeneratedP256Key_thenWalletRejectsTheUnusedKey() throws Exception {
        final var holder = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        entry.setProofsFromJwt(List.of(JwtProof.ed25519(TestSdJwtVc.ISSUER_DID, "nonce", holder)));
        prepareStrictCollection(issued);

        assertThatThrownBy(() -> entry.storeReceivedCredential(issued.serialized()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("holder key");
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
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
    void collectedCredential_whenIssuedWithTrustedKeyAndAdvertisedVct_thenWalletStoresItsBinding() {
        prepareStrictCollection(issued);

        entry.storeReceivedCredential(issued.serialized());

        assertThat(entry.heldCredentials())
                .containsExactly(new HeldCredential(issued.serialized(),
                        new HolderKey.P256(entry.getHolderKeyPairs().get(1), entry.getHolderPublicKeys().get(1))));
    }

    private void prepareStrictCollection(TestSdJwtVc credential) {
        entry.clearIssuedCredentials();
        entry.getWallet().setTrustedCredentialSigner(new TrustedWalletSigner(
                TestSdJwtVc.ISSUER_KID, credential.issuerPublicKey()));
        final var configuration = new JsonObject();
        configuration.addProperty("vct", TestSdJwtVc.VCT);
        entry.setCredentialConfigurationSupported(configuration);
    }
}
