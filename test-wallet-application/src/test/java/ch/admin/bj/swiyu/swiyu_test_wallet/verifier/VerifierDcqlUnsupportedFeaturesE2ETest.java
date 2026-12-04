package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_FORMAT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_VCT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Business Verifier management API: a DCQL feature the Verifier does not implement must be rejected when the verification
 * is created, never accepted and silently ignored (fail-open).
 *
 * <p>Origin: EIDSEC-889 "Gaps in DCQL implementation". This class keeps only the features the Verifier image {@code main}
 * still accepts at creation (measured 2026-12-04), as evidence of the defect. Features it already rejects
 * ({@code multiple}, {@code credential_sets}, {@code claim_sets}, non SD-JWT VC formats) and the structure of
 * {@code trusted_authorities} belong to Verifier unit and integration tests. A presentation against an accepted non-did
 * authority fails closed (no credential matches), so the defect is a management API contract gap, not a fail-open at
 * presentation.
 *
 * <p>Expected behavior and sources:
 * <ul>
 *   <li>{@code trusted_authorities} types {@code aki}, {@code etsi_tl}, {@code openid_federation}, or unknown: Swiss
 *       verification profile §6.1.1 says none of the OID4VP types apply and defines only {@code did} (overrides OID4VP 1.0
 *       §6.1.1.1 to §6.1.1.3).</li>
 *   <li>{@code meta.doctype_value}: ISO mdoc, Swiss verification profile §7.2 "NOT SUPPORTED".</li>
 *   <li>{@code meta.type_values}: W3C VC only (OID4VP 1.0 Appendix B.1.1); the Swiss profile is silent. Rejection is the
 *       EIDSEC-889 product requirement, not a specification rule.</li>
 * </ul>
 * The request JSON is built by hand because the generated client omits {@code trusted_authorities}.
 */
@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseWallet(dpop = true, encryption = true)
@Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
@Tag(ReportingTags.UCV_M1A_CREATE_VERIFICATION_MANAGEMENT_ENTRY)
class VerifierDcqlUnsupportedFeaturesE2ETest extends BaseTest {

    private static final ObjectMapper JSON = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    static Stream<Arguments> unsupportedFeatures() {
        return Stream.of(
                Arguments.of("trusted_authorities type aki (Swiss 6.1.1)",
                        (Consumer<Map<String, Object>>) dcql -> query(dcql).put("trusted_authorities",
                                List.of(authority("aki", "s9tIpPmhxdiuNkHMEWNpYim8S8Y")))),
                Arguments.of("trusted_authorities type etsi_tl (Swiss 6.1.1)",
                        (Consumer<Map<String, Object>>) dcql -> query(dcql).put("trusted_authorities",
                                List.of(authority("etsi_tl", "https://lotl.example.com")))),
                Arguments.of("trusted_authorities type openid_federation (Swiss 6.1.1)",
                        (Consumer<Map<String, Object>>) dcql -> query(dcql).put("trusted_authorities",
                                List.of(authority("openid_federation", "https://trustanchor.example.com")))),
                Arguments.of("trusted_authorities of an unknown type (Swiss 6.1.1)",
                        (Consumer<Map<String, Object>>) dcql -> query(dcql).put("trusted_authorities",
                                List.of(authority("unknown_type", "anything")))),
                Arguments.of("meta doctype_value (Swiss 7.2, mdoc)",
                        (Consumer<Map<String, Object>>) dcql -> meta(query(dcql)).put("doctype_value", "org.iso.18013.5.1.mDL")),
                Arguments.of("meta type_values (OID4VP B.1.1, W3C VC)",
                        (Consumer<Map<String, Object>>) dcql -> meta(query(dcql)).put("type_values",
                                List.of(List.of("VerifiableCredential")))));
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Business Verifier creates a verification whose DCQL query uses only supported features",
            description = """
                    Given the DCQL query used as baseline by the rejection test of this class, with a did trusted authority.
                    When the Business Verifier creates the verification.
                    Then the Verifier accepts it and the Request Object carries the did trusted authority unchanged.
                    Spec: OID4VP 1.0 §6.1 and §6.1.1; Swiss verification profile §6.1.1. Control test for EIDSEC-889: a rejection must come from the unsupported feature, not from the baseline.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    void createVerification_whenDcqlUsesOnlySupportedFeatures_thenAccepted() throws Exception {
        // Given
        final Map<String, Object> dcql = baselineDcql();
        query(dcql).put("trusted_authorities", List.of(authority("did", issuerConfig.getIssuerDid())));

        // When
        final ManagementResponse verification = createVerification(dcql, List.of(issuerConfig.getIssuerDid()));
        final JsonNode requestObject = JSON.valueToTree(SignedJWT
                .parse(wallet.getVerificationDetailSigned(verification.getVerificationDeeplink()))
                .getJWTClaimsSet().getClaims());

        // Then
        assertThat(verification.getState().getValue())
                .isEqualTo("PENDING");
        assertThat(requestObject.at("/dcql_query/credentials/0/trusted_authorities"))
                .isEqualTo(JSON.valueToTree(List.of(authority("did", issuerConfig.getIssuerDid()))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("unsupportedFeatures")
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Business Verifier cannot create a verification whose DCQL query uses an unsupported feature",
            description = """
                    Given the supported baseline DCQL query changed to use one feature the Verifier does not implement.
                    When the Business Verifier creates the verification.
                    Then the Verifier answers HTTP 400 and stores no verification, instead of accepting and silently ignoring the feature.
                    Deviation: the Business Verifier requests a non-did trusted authority, mdoc doctype_value, or W3C type_values.
                    Spec: Swiss verification profile §6.1.1 and §7.2; OID4VP 1.0 Appendix B.1.1; EIDSEC-889.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    void createVerification_whenDcqlUsesUnsupportedFeature_thenRejectedWithoutPersistence(
            final String feature, final Consumer<Map<String, Object>> change
    ) throws SQLException {
        // Given
        final Map<String, Object> dcql = baselineDcql();
        change.accept(dcql);
        final long storedBefore = countStoredVerifications();

        // When
        final HttpClientErrorException error = assertThrows(HttpClientErrorException.class,
                () -> createVerification(dcql, List.of(issuerConfig.getIssuerDid())),
                feature + " must be rejected, not accepted and ignored");

        // Then
        ApiErrorAssert.assertThat(error)
                .hasStatus(400);
        assertThat(JSON.readTree(error.getResponseBodyAsString()).path("error_description").asText())
                .as("The Business Verifier must learn why the request is rejected")
                .isNotBlank();
        assertThat(countStoredVerifications())
                .isEqualTo(storedBefore);
    }

    /** One SD-JWT VC Credential Query with one claim id, holder binding, and no optional DCQL feature. */
    private static Map<String, Object> baselineDcql() {
        final Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("vct_values", List.of(DEFAULT_VCT));
        final Map<String, Object> query = new LinkedHashMap<>();
        query.put("id", DEFAULT_CREDENTIAL_ID);
        query.put("format", DEFAULT_FORMAT);
        query.put("meta", meta);
        query.put("claims", List.of(Map.of("id", "holder_name", "path", List.of("name"))));
        query.put("require_cryptographic_holder_binding", true);
        final Map<String, Object> dcql = new LinkedHashMap<>();
        dcql.put("credentials", List.of(query));
        return dcql;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> query(final Map<String, Object> dcql) {
        return ((List<Map<String, Object>>) dcql.get("credentials")).getFirst();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> meta(final Map<String, Object> query) {
        return (Map<String, Object>) query.get("meta");
    }

    private static Map<String, Object> authority(final String type, final String value) {
        return Map.of("type", type, "values", List.of(value));
    }

    private ManagementResponse createVerification(final Map<String, Object> dcql, final List<String> acceptedIssuerDids) {
        final Map<String, Object> request = new LinkedHashMap<>();
        request.put("response_mode", "direct_post.jwt");
        request.put("accepted_issuer_dids", acceptedIssuerDids);
        request.put("dcql_query", dcql);
        return JSON.readValue(restClient.post()
                .uri(currentVerifier.serviceUrl() + "/management/api/verifications")
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .retrieve()
                .body(String.class), ManagementResponse.class);
    }

    private long countStoredVerifications() throws SQLException {
        final String sql = "SELECT count(*) FROM " + currentVerifier.imageConfig().getDbSchema() + ".management";
        try (var statement = connection.prepareStatement(sql); var row = statement.executeQuery()) {
            row.next();
            return row.getLong(1);
        }
    }
}
