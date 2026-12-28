package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.text.ParseException;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.CRYPTO_AGILITY)
class IssuerAlgorithmAgilityTest extends BaseTest {

    private static final List<String> SUPPORTED_PROOF_ALGORITHMS = List.of("ES256", "Ed25519");

    @ParameterizedTest(name = "{0} proof with {1}")
    @CsvSource({"ES256, SIGNATURE", "Ed25519, SIGNATURE", "ES256, AUDIENCE", "Ed25519, AUDIENCE"})
    @XrayTest(key = "EIDOMNI-1783",
            summary = "Invalid holder proof signatures and audiences prevent issuance for both advertised algorithms",
            description = """
                    Given a valid offer and a fresh nonce for one holder key.
                    When the Wallet submits a damaged signature or a signed proof meant for a different issuer.
                    Then the Issuer returns invalid_proof without issuing a credential or changing the offer state.
                    Deviation: Only the signature or the signed audience differs from a valid proof.
                    Spec: OID4VCI 1.0 §8 and Appendix F.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void credentialRequest_whenProofIsInvalid_thenNoCredentialIsIssued(
            final String algorithm, final ProofDeviation deviation) throws Exception {
        // Given
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile());
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        final var before = issuerManager.getStatusById(offer.getManagementId()).getStatus();
        final var nonce = wallet.collectCNonce(entry);
        final var request = invalidProofRequest(entry, nonce, algorithm, deviation);

        // When
        final var error = assertThrows(HttpClientErrorException.class,
                () -> wallet.postCredentialRequestWithCustomPayload(entry, request));

        // Then
        ApiErrorAssert.assertThat(error).hasStatus(400).hasError("invalid_proof");
        final var body = new ObjectMapper().readTree(error.getResponseBodyAsString());
        assertThat(body.has("credentials")).isFalse();
        assertThat(body.has("transaction_id")).isFalse();
        assertThat(issuerManager.getStatusById(offer.getManagementId()).getStatus()).isEqualTo(before);
    }

    private enum ProofDeviation { SIGNATURE, AUDIENCE }

    @Test
    @XrayTest(
            key = "EIDOMNI-1315",
            summary = "Issuer accepts an Ed25519-signed OID4VCI Proof JWT",
            description = """
                    Given issuer metadata advertises ES256 and Ed25519 for JWT holder-binding proofs.
                    And a wallet creates an Ed25519 Proof JWT bound to the issuer audience and a fresh c_nonce.
                    When the wallet submits the credential request through the complete OID4VCI flow.
                    Then the Generic Issuer validates the proof, issues the credential, and binds it to the Ed25519 key.
                    """
    )
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void boundCredential_whenProofJwtUsesEd25519_thenIssuanceSucceeds() throws Exception {
        // Given
        final String credentialConfigurationId = CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
        final Map<String, Object> subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                credentialConfigurationId,
                subjectClaims
        );
        final WalletBatchEntry walletEntry = wallet.createWalletBatchEntry();
        walletEntry.receiveDeepLinkAndValidateIt(toUri(offer.getOfferDeeplink()));
        walletEntry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(walletEntry));
        walletEntry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(walletEntry));
        walletEntry.setCredentialConfigurationSupported();

        assertThat(walletEntry.getIssuerMetadata()
                .getCredentialConfigurationsSupported()
                .get(credentialConfigurationId)
                .getProofTypesSupported()
                .get("jwt")
                .getProofSigningAlgValuesSupported())
                .as("Algorithms advertised for OID4VCI JWT proofs")
                .containsExactlyElementsOf(SUPPORTED_PROOF_ALGORITHMS);

        walletEntry.setToken(wallet.collectToken(walletEntry));
        final String cNonce = wallet.collectCNonce(walletEntry);
        walletEntry.setCNonce(cNonce);
        final OctetKeyPair holderKey = new OctetKeyPairGenerator(Curve.Ed25519)
                .algorithm(JWSAlgorithm.Ed25519)
                .keyUse(KeyUse.SIGNATURE)
                .keyID("holder-ed25519-key")
                .generate();
        walletEntry.setProofsFromJwt(List.of(JwtProof.ed25519(
                walletEntry.getIssuerMetadata().getCredentialIssuer(),
                cNonce,
                holderKey
        )));

        // When
        wallet.getVerifiableCredentialFromIssuer(walletEntry);

        // Then
        final SignedJWT proofJwt = SignedJWT.parse(walletEntry.getLastRequestProofs().getFirst());
        assertThat(proofJwt.getHeader().getAlgorithm())
                .as("OID4VCI Proof JWT algorithm")
                .isEqualTo(JWSAlgorithm.Ed25519);
        assertThat(proofJwt.getHeader().getType())
                .as("OID4VCI Proof JWT type")
                .isEqualTo(new JOSEObjectType("openid4vci-proof+jwt"));
        assertThat(proofJwt.getHeader().getJWK())
                .as("Public holder key embedded in the Proof JWT")
                .isEqualTo(holderKey.toPublicJWK());
        assertThat(proofJwt.getJWTClaimsSet().getAudience())
                .as("OID4VCI Proof JWT audience")
                .containsExactly(walletEntry.getIssuerMetadata().getCredentialIssuer());
        assertThat(proofJwt.getJWTClaimsSet().getStringClaim("nonce"))
                .as("OID4VCI Proof JWT c_nonce")
                .isEqualTo(cNonce);

        SdJwtBatchAssert.assertThat(walletEntry.getIssuedCredentials())
                .hasBatchSize(1)
                .areUnique()
                .allHaveExactlyInAnyOrderDisclosures(subjectClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final SignedJWT issuedCredential = SignedJWT.parse(
                walletEntry.getIssuedCredentials().getFirst().split("~", 2)[0]
        );
        final Map<String, Object> confirmationClaim = issuedCredential
                .getJWTClaimsSet()
                .getJSONObjectClaim("cnf");
        assertThat(confirmationClaim)
                .as("Issued credential confirmation claim")
                .containsKey("jwk");

        @SuppressWarnings("unchecked")
        final JWK credentialHolderKey = JWK.parse((Map<String, Object>) confirmationClaim.get("jwk"));
        assertThat(credentialHolderKey.toPublicJWK())
                .as("Credential is bound to the Ed25519 key proven by the wallet")
                .isEqualTo(holderKey.toPublicJWK());
    }

    private String invalidProofRequest(final WalletBatchEntry entry, final String nonce,
                                       final String algorithm, final ProofDeviation deviation)
            throws JOSEException, ParseException {
        final var audience = deviation == ProofDeviation.AUDIENCE
                ? "https://other-issuer.invalid" : entry.getIssuerMetadata().getCredentialIssuer();
        final var proof = "Ed25519".equals(algorithm)
                ? JwtProof.ed25519(audience, nonce, new OctetKeyPairGenerator(Curve.Ed25519).generate())
                : JwtProof.builder().credentialIssuerURI(audience).cNonce(nonce)
                        .keyPair(entry.getHolderKeyPairs().getFirst()).publicJwk(entry.getHolderPublicKeys().getFirst()).build();
        entry.setProofsFromJwt(List.of(proof));
        final var mapper = new ObjectMapper();
        final var payload = (ObjectNode) mapper.readTree(wallet.createCredentialRequestPayload(entry));
        final var jwt = SignedJWT.parse(entry.getLastRequestProofs().getFirst());
        assertThat(jwt.getHeader().getAlgorithm().getName()).isEqualTo(algorithm);
        assertThat(JdkSignature.verifies(jwt, jwt.getHeader().getJWK())).isTrue();
        if (deviation == ProofDeviation.SIGNATURE) {
            final var bytes = jwt.getSignature().decode();
            bytes[0] ^= 1;
            final var invalid = new SignedJWT(jwt.getHeader().toBase64URL(), jwt.getPayload().toBase64URL(),
                    Base64URL.encode(bytes));
            assertThat(JdkSignature.verifies(invalid, jwt.getHeader().getJWK())).isFalse();
            payload.withObject("proofs").putArray("jwt").add(invalid.serialize());
        }
        return mapper.writeValueAsString(payload);
    }
}
