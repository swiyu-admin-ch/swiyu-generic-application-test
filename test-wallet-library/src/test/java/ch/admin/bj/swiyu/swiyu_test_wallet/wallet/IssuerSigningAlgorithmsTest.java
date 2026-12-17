package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.OAuthAuthorizationServerMetadata;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyAttestation;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IssuerSigningAlgorithmsTest {
    private static final String CREDENTIAL_ALGS = "credential_signing_alg_values_supported";
    private static final String PROOF_ALGS = "proof_signing_alg_values_supported";
    private static final String ISSUER = "https://issuer.example";
    private final Wallet wallet = new Wallet(RestClient.create(), null, null);
    private final WalletBatchEntry entry = wallet.createWalletBatchEntry();
    private final JsonObject configuration = JsonParser.parseString("""
            {"vct":"https://example.com/vct","credential_signing_alg_values_supported":["ES256"],
             "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}}
            """).getAsJsonObject();
    private TestSdJwtVc issued;

    @BeforeEach
    void setUp() {
        entry.generateHolderKeys(1);
        entry.setCredentialConfigurationSupported(configuration);
        issued = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst());
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, issued.issuerPublicKey()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "EdDSA", "ed25519"})
    void collection_whenValidEd25519SignatureIsNotAdvertised_thenRejectsBeforeStorage(String advertised)
            throws Exception {
        // Given
        final var supported = configuration.getAsJsonArray(CREDENTIAL_ALGS);
        supported.set(0, new JsonPrimitive(advertised));
        final var issuer = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var credential = SdJwtCredential.parse(issued.serialized()).resign().signedWithEd25519(issuer).build();
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, issuer.toPublicJWK()));
        assertThat(JdkSignature.verifies(SignedJWT.parse(credential.issuerSignedJwt()), issuer.toPublicJWK()))
                .isTrue();

        // When / Then
        assertThatThrownBy(() -> entry.storeReceivedCredential(credential.serialize()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(CREDENTIAL_ALGS)
                .hasMessageContaining("Ed25519")
                .hasMessageContaining("[" + advertised + "]");
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void collection_whenNewSigningKeyIsOnlyAdvertisedForProofs_thenPreviousCredentialIsRetained(boolean deferred)
            throws Exception {
        // Given
        entry.setProofsFromJwt(List.of(holderProof(null)));
        entry.storeReceivedCredential(issued.serialized());
        entry.beginDeferredIssuance(UUID.randomUUID());
        configuration.getAsJsonObject("proof_types_supported").getAsJsonObject("jwt")
                .getAsJsonArray(PROOF_ALGS).add("Ed25519");
        final var rotated = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var replacement = SdJwtCredential.parse(issued.serialized()).resign().signedWithEd25519(rotated).build();
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, rotated.toPublicJWK()));
        assertThat(JdkSignature.verifies(SignedJWT.parse(replacement.issuerSignedJwt()), rotated.toPublicJWK()))
                .isTrue();

        // When / Then
        assertThatThrownBy(() -> entry.storeReceivedCredentials(List.of(replacement.serialize()), deferred))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(CREDENTIAL_ALGS)
                .hasMessageContaining("Ed25519")
                .hasMessageContaining("[ES256]");
        assertThat(entry.getIssuedCredentials())
                .containsExactly(issued.serialized());
    }

    @Test
    void collection_whenIssuerSupportsBothAlgorithms_thenEd25519CredentialAndEs256ProofAreIndependent() throws Exception {
        // Given
        final var issuer = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var credential = SdJwtCredential.parse(issued.serialized()).resign().signedWithEd25519(issuer).build();
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, issuer.toPublicJWK()));
        configuration.getAsJsonArray(CREDENTIAL_ALGS).add("Ed25519");
        entry.setProofsFromJwt(List.of(holderProof(null)));

        // When
        final var proofs = entry.serializeRequestProofs();
        entry.storeReceivedCredential(credential.serialize());

        // Then
        assertThat(SignedJWT.parse(proofs.getFirst()).getHeader().getAlgorithm().getName())
                .isEqualTo("ES256");
        assertThat(entry.getIssuedCredentials())
                .containsExactly(credential.serialize());
    }

    @ParameterizedTest
    @ValueSource(strings = {"[\"Ed25519\"]", "[\"es256\"]", "[]", "null", "\"ES256\"", "[\"ES256\",null]"})
    void collection_whenListIsIncompatibleOrMalformed_thenValidEs256CredentialIsRejected(String algorithms) {
        // Given
        configuration.add(CREDENTIAL_ALGS, JsonParser.parseString(algorithms));

        // When / Then
        assertThatThrownBy(() -> entry.storeReceivedCredential(issued.serialized()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(CREDENTIAL_ALGS);
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void collection_whenOneSignatureIsInvalid_thenThePreviousInventoryIsUnchanged(boolean deferred) {
        // Given
        entry.setProofsFromJwt(List.of(holderProof(null)));
        entry.beginDeferredIssuance(UUID.randomUUID());
        entry.storeReceivedCredential(issued.serialized());
        final String invalid = SdJwtCredential.parse(issued.serialized()).withCorruptedIssuerSignature().serialize();

        // When / Then
        assertThatThrownBy(() -> entry.storeReceivedCredentials(List.of(issued.serialized(), invalid), deferred))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trusted signer");
        assertThat(entry.getIssuedCredentials())
                .containsExactly(issued.serialized());
    }

    @Test
    void deferredCollection_whenNewProofsArePrepared_thenOnlyTheOriginalHolderKeyMatches() {
        // Given
        entry.setProofsFromJwt(List.of(holderProof(null)));
        entry.beginDeferredIssuance(UUID.randomUUID());
        final var original = entry.getProofs().getFirst().holderKey();
        entry.generateHolderKeys(1);
        entry.setProofsFromJwt(List.of(holderProof(null)));
        final var other = TestSdJwtVc.issueFor(entry.getHolderPublicKeys().getFirst());

        // When
        entry.storeReceivedCredentials(List.of(issued.serialized()), true);

        // Then
        assertThat(entry.heldCredential(0).holderKey())
                .isEqualTo(original);
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(TestSdJwtVc.ISSUER_KID, other.issuerPublicKey()));
        assertThatThrownBy(() -> entry.storeReceivedCredentials(List.of(other.serialized()), true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("holder key");
        assertThat(entry.getIssuedCredentials())
                .containsExactly(issued.serialized());
    }

    @Test
    void collection_whenIssuerKeyIsUnknown_thenRejectsEvenIfAlgorithmIsAdvertised() {
        // Given
        wallet.setTrustedCredentialSigner(null);

        // When / Then
        assertThatThrownBy(() -> entry.storeReceivedCredential(issued.serialized()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No trusted Issuer");
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
    }

    @Test
    void proofs_whenOnlyCredentialListIncludesEd25519_thenRejectsSecondHolderProof() throws Exception {
        // Given
        configuration.getAsJsonArray(CREDENTIAL_ALGS).add("Ed25519");
        final var key = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        entry.setProofsFromJwt(List.of(holderProof(null), JwtProof.ed25519(ISSUER, "nonce", key)));

        // When / Then
        assertThatThrownBy(entry::serializeRequestProofs)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(PROOF_ALGS)
                .hasMessageContaining("Ed25519");
        assertThat(entry.getLastRequestProofs())
                .isEmpty();
    }

    @Test
    void proofs_whenJwtProofTypeIsMissing_thenRejectsTheProof() {
        // Given
        configuration.remove("proof_types_supported");
        entry.setProofsFromJwt(List.of(holderProof(null)));

        // When / Then
        assertThatThrownBy(entry::serializeRequestProofs)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(PROOF_ALGS);
    }

    @Test
    void proofs_whenOnlyTheAttestationAlgorithmIsMissing_thenReportsTheAttestation() throws Exception {
        // Given
        final var authority = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var attestation = KeyAttestation.forKey(entry.getHolderPublicKeys().getFirst(), "nonce")
                .signedByEd25519(authority, "did:example:authority#key", "did:example:authority").build();
        entry.setProofsFromJwt(List.of(holderProof(attestation)));

        // When / Then
        assertThatThrownBy(entry::serializeRequestProofs)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("key_attestation")
                .hasMessageContaining(PROOF_ALGS)
                .hasMessageContaining("Ed25519");
    }

    @Test
    void dpop_whenOnlyTheAuthorizationServerExcludesEs256_thenStopsBeforeTokenRequest() {
        // Given
        entry.setIssuerWellKnownConfiguration(new OAuthAuthorizationServerMetadata()
                .dpopSigningAlgValuesSupported(List.of("Ed25519")));
        final var proof = wallet.createDpopProof(ISSUER, "nonce");

        // When / Then
        assertThatThrownBy(() -> wallet.collectTokenWithDPoP(entry, proof))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("dpop_signing_alg_values_supported")
                .hasMessageContaining("ES256");
    }

    @Test
    void dpop_whenAuthorizationServerOmitsAlgorithms_thenDefaultsToSwissEs256() {
        // Given
        entry.setIssuerWellKnownConfiguration(new OAuthAuthorizationServerMetadata());
        final var proof = wallet.createDpopProof(ISSUER, "nonce");

        // When / Then
        assertThat(WalletSigningAlgorithms.checkDpop(entry, proof))
                .isEqualTo(proof);
    }

    private JwtProof holderProof(String attestation) {
        return JwtProof.builder().credentialIssuerURI(ISSUER).cNonce("nonce")
                .keyPair(entry.getHolderKeyPairs().getFirst()).publicJwk(entry.getHolderPublicKeys().getFirst())
                .keyAttestation(attestation).build();
    }
}
