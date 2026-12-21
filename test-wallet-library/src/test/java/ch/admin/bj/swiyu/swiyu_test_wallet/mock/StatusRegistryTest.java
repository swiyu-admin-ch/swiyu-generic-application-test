package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.ECCryptoSupport;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.text.ParseException;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockserver.model.HttpRequest.request;

/**
 * The Status Registry mock is the oracle for every status test, so its own behavior is checked here without MockServer:
 * which issuer signs a list, what it serves for a list nobody owns, and the {@code bits} and {@code lst} it serves.
 *
 * <p>Specification: Token Status List draft 20 §4.2 (`bits` is 1, 2, 4 or 8, `lst`) and §5.1 (Status List Token in JWT
 * format), Swiss VC profile (`typ` `statuslist+jwt`, `exp` and an absolute `kid`).
 */
class StatusRegistryTest {

    private static final String ENTRIES_PATH = "/api/v1/status/business-entities/%s/status-list-entries/";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private StatusRegistry registry;
    private IssuerConfig issuer;
    private IssuerConfig otherIssuer;

    @BeforeEach
    void setUp() {
        final RegisteredActors actors = new RegisteredActors();
        registry = new StatusRegistry(actors);
        issuer = newIssuer();
        otherIssuer = newIssuer();
        actors.addIssuer(issuer);
        actors.addIssuer(otherIssuer);
    }

    private static IssuerConfig newIssuer() {
        return IssuerConfig.createIssuerConfig(
                URI.create("https://mockserver:1080/api/v1/did/" + UUID.randomUUID()), false, null);
    }

    private static String id() {
        return UUID.randomUUID().toString();
    }

    private static boolean verifies(final String token, final IssuerConfig signer) throws ParseException, JOSEException {
        return SignedJWT.parse(token).verify(
                new ECDSAVerifier(KeyUtil.createJWKFromKeyPair(signer.getKeyPair()).toECKey()));
    }

    /** What a Credential Issuer PUTs: a Status List Token with its own {@code bits} and {@code lst}. */
    private static String publishedToken(final IssuerConfig publisher, final int bits, final String lst) throws JOSEException {
        final SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("statuslist+jwt")).keyID("k").build(),
                new JWTClaimsSet.Builder().claim("status_list", Map.of("bits", bits, "lst", lst)).build());
        jwt.sign(ECCryptoSupport.createECDSASigner(publisher.getKeyPair().getPrivate()));
        return jwt.serialize();
    }

    @Test
    void statusListToken_whenOriginalRequested_thenOnlyServesTheLatestIssuerUploadForThatList() throws Exception {
        final String listId = id();
        final String otherId = id();
        final String initial = publishedToken(issuer, 2, "initial");
        final String updated = publishedToken(issuer, 2, "updated");
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);
        registry.onStatusListCreated(otherIssuer.getSwiyuPartnerId(), otherId);
        registry.serveOriginalToken("https://mockserver:1080/api/v1/statuslist/" + listId + ".jwt");
        assertThat(registry.statusListToken(listId))
                .isEmpty();
        assertThat(verifies(registry.statusListToken(otherId).orElseThrow(), otherIssuer))
                .isTrue();

        registry.onStatusListPublished(listId, initial);
        assertThat(registry.statusListToken(listId))
                .contains(initial);
        registry.onStatusListPublished(listId, updated);
        assertThat(registry.statusListToken(listId))
                .contains(updated);
        registry.resetFaults();
        assertThat(registry.statusListToken(listId).orElseThrow())
                .isNotEqualTo(updated);
    }

    @Test
    void statusListToken_whenNoIssuerOwnsTheList_thenIsEmptyInsteadOfAListSignedByAnotherIssuer() {
        assertThat(registry.statusListToken(id()))
                .isEmpty();
    }

    @Test
    void statusListToken_whenTheListWasCreatedForAnIssuersBusinessEntity_thenThatIssuerSignsIt() throws Exception {
        final String listId = id();

        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);

        final String token = registry.statusListToken(listId).orElseThrow();
        assertThat(verifies(token, issuer)).isTrue();
        assertThat(verifies(token, otherIssuer)).isFalse();
        final SignedJWT jwt = SignedJWT.parse(token);
        assertThat(jwt.getHeader().getType().getType())
                .isEqualTo("statuslist+jwt");
        assertThat(jwt.getHeader().getKeyID())
                .isEqualTo(issuer.getIssuerAssertKeyId());
        assertThat(jwt.getJWTClaimsSet().getIssuer())
                .isEqualTo(issuer.getIssuerDid());
        assertThat(jwt.getJWTClaimsSet().getExpirationTime().toInstant())
                .as("Swiss VC profile 5.1: exp is REQUIRED")
                .isAfter(Instant.now());
    }

    @Test
    void statusListToken_whenTheListWasCreatedForAnUnknownBusinessEntity_thenNobodyOwnsIt() {
        final String listId = id();

        registry.onStatusListCreated(UUID.randomUUID().toString(), listId);

        assertThat(registry.statusListToken(listId))
                .isEmpty();
    }

    @Test
    void statusListEntries_whenRegisteredPartnerHasNoEntries_thenReturnsAnEmptyPage() {
        registry.onStatusListCreated(otherIssuer.getSwiyuPartnerId(), id());

        final var response = registry.statusListEntriesResponse(request()
                .withPath(ENTRIES_PATH.formatted(issuer.getSwiyuPartnerId()))
                .withQueryStringParameter("page", "0")
                .withQueryStringParameter("size", "1"));

        assertThat(response.getStatusCode()).isEqualTo(200);
        final var body = JSON.readTree(response.getBodyAsString());
        assertThat(body.path("content")).isEmpty();
        assertThat(body.path("totalElements").asInt(-1)).isZero();
        assertThat(body.path("totalPages").asInt(-1)).isZero();
        assertThat(body.path("size").asInt()).isEqualTo(1);
        assertThat(body.path("empty").asBoolean()).isTrue();
    }

    @Test
    void statusListEntries_whenPartnerHasMultipleEntries_thenReturnsOnlyTheRequestedPageOfItsOwnEntries() {
        final String first = "00000000-0000-4000-8000-000000000001";
        final String second = "00000000-0000-4000-8000-000000000002";
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), first);
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), second);
        registry.onStatusListCreated(otherIssuer.getSwiyuPartnerId(), id());

        final var response = registry.statusListEntriesResponse(request()
                .withPath(ENTRIES_PATH.formatted(issuer.getSwiyuPartnerId()))
                .withQueryStringParameter("page", "1")
                .withQueryStringParameter("size", "1")
                .withQueryStringParameter("sort", "id,asc"));

        assertThat(response.getStatusCode()).isEqualTo(200);
        final var body = JSON.readTree(response.getBodyAsString());
        assertThat(body.path("totalElements").asInt()).isEqualTo(2);
        assertThat(body.path("totalPages").asInt()).isEqualTo(2);
        assertThat(body.path("last").asBoolean()).isTrue();
        final var content = body.path("content");
        assertThat(content).hasSize(1);
        final var entry = content.get(0);
        assertThat(entry.path("id").asString()).isEqualTo(second);
        assertThat(Instant.parse(entry.path("updatedAt").asString()))
                .isEqualTo(Instant.parse(entry.path("createdAt").asString()));
    }

    @Test
    void statusListEntries_whenPartnerIsUnknown_thenAccessIsDenied() {
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), id());

        final var response = registry.statusListEntriesResponse(request().withPath(ENTRIES_PATH.formatted(id())));

        assertThat(response.getStatusCode()).isEqualTo(403);
    }

    @Test
    void statusListToken_whenTwoIssuersOwnOneListEach_thenEachListIsSignedByItsOwnIssuer() throws Exception {
        final String first = id();
        final String second = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), first);
        registry.onStatusListCreated(otherIssuer.getSwiyuPartnerId(), second);

        assertThat(verifies(registry.statusListToken(first).orElseThrow(), issuer)).isTrue();
        assertThat(verifies(registry.statusListToken(second).orElseThrow(), otherIssuer)).isTrue();
    }

    @Test
    void statusListToken_whenTheOwnerIsSetExplicitly_thenItOverridesTheBusinessEntity() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);

        registry.setCurrent(otherIssuer.getIssuerDid(), "https://mockserver:1080/api/v1/statuslist/" + listId + ".jwt");

        assertThat(verifies(registry.statusListToken(listId).orElseThrow(), otherIssuer)).isTrue();
    }

    @Test
    void statusListToken_whenTheIssuerPublishedAList_thenItsBitsAndLstAreServed() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);

        registry.onStatusListPublished(listId, publishedToken(issuer, 4, "eNpjYAAAAAIAAQ"));

        final Map<String, Object> statusList = SignedJWT.parse(registry.statusListToken(listId).orElseThrow())
                .getJWTClaimsSet().getJSONObjectClaim("status_list");
        assertThat(statusList.get("bits"))
                .as("Token Status List §4.2: bits is a JSON integer, and it is the one the Credential Issuer chose")
                .isEqualTo(4L);
        assertThat(statusList.get("lst"))
                .isEqualTo("eNpjYAAAAAIAAQ");
    }

    @Test
    void statusListToken_whenNothingWasPublishedYet_thenServesAnEmptyTwoBitList() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);

        final Map<String, Object> statusList = SignedJWT.parse(registry.statusListToken(listId).orElseThrow())
                .getJWTClaimsSet().getJSONObjectClaim("status_list");

        assertThat(statusList.get("bits")).isEqualTo(2L);
        assertThat((String) statusList.get("lst")).isNotBlank();
    }

    @Test
    void onStatusListPublished_whenTheBodyIsNotAStatusListToken_thenTheListIsKeptAsItWas() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);
        registry.onStatusListPublished(listId, publishedToken(issuer, 8, "AAAA"));

        registry.onStatusListPublished(listId, "not a token");

        final Map<String, Object> statusList = SignedJWT.parse(registry.statusListToken(listId).orElseThrow())
                .getJWTClaimsSet().getJSONObjectClaim("status_list");
        assertThat(statusList.get("bits")).isEqualTo(8L);
    }

    @Test
    void statusListToken_whenTheSignatureFaultIsOn_thenTheTokenNoLongerVerifiesUntilTheFaultsAreReset() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);

        registry.enableCorruptSignature();
        assertThat(registry.servesCorruptSignature()).isTrue();
        assertThat(verifies(registry.statusListToken(listId).orElseThrow(), issuer)).isFalse();

        registry.resetFaults();
        assertThat(registry.servesCorruptSignature()).isFalse();
        assertThat(verifies(registry.statusListToken(listId).orElseThrow(), issuer)).isTrue();
    }

    @Test
    void resetFaults_whenUpdatesWereFailing_thenTheyWorkAgain() {
        registry.enableUpdateError();
        assertThat(registry.updatesFail()).isTrue();

        registry.resetFaults();

        assertThat(registry.updatesFail()).isFalse();
    }

    @Test
    void statusListToken_whenExpiredFaultIsOn_thenOnlyItsDatesChangeAndResetRestoresValidity() throws Exception {
        final String listId = id();
        registry.onStatusListCreated(issuer.getSwiyuPartnerId(), listId);
        final SignedJWT original = SignedJWT.parse(registry.statusListToken(listId).orElseThrow());

        registry.enableExpiredToken();
        final SignedJWT expired = SignedJWT.parse(registry.statusListToken(listId).orElseThrow());

        assertThat(verifies(expired.serialize(), issuer))
                .isTrue();
        assertThat(expired.getHeader().toJSONObject())
                .isEqualTo(original.getHeader().toJSONObject());
        final var originalClaims = new java.util.LinkedHashMap<>(original.getJWTClaimsSet().getClaims());
        final var expiredClaims = new java.util.LinkedHashMap<>(expired.getJWTClaimsSet().getClaims());
        originalClaims.keySet().removeAll(java.util.Set.of("iat", "exp"));
        expiredClaims.keySet().removeAll(java.util.Set.of("iat", "exp"));
        assertThat(expiredClaims)
                .isEqualTo(originalClaims);
        assertThat(expired.getJWTClaimsSet().getExpirationTime().toInstant())
                .isBefore(Instant.now());
        assertThat(expired.getJWTClaimsSet().getExpirationTime().toInstant())
                .isEqualTo(expired.getJWTClaimsSet().getIssueTime().toInstant().plusSeconds(60));

        registry.resetFaults();
        assertThat(SignedJWT.parse(registry.statusListToken(listId).orElseThrow())
                .getJWTClaimsSet().getExpirationTime().toInstant())
                .isAfter(Instant.now());
    }
}
