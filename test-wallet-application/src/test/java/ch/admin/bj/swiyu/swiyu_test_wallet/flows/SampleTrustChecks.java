package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.TrustConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import ch.admin.eid.did_sidekicks.DidSidekicksException;
import ch.admin.eid.didresolver.DidResolveException;
import ch.admin.eid.didresolver.Did;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.zip.InflaterInputStream;

import static org.assertj.core.api.Assertions.assertThat;

/** Real Sandbox trust evidence for the sample journey, anchored in Swiss Profile Trust's documented root DIDs. */
final class SampleTrustChecks {
    private static final String IDENTIFIER_HOST = "identifier-reg.trust-infra.swiyu-int.admin.ch";
    private static final String STATUS_HOST = "status-reg.trust-infra.swiyu-int.admin.ch";
    private static final String TRUST_HOST = "trust-reg.trust-infra.swiyu-int.admin.ch";
    private static final String TRUST_DID = "did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:"
            + IDENTIFIER_HOST + ":api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37";
    private static final String TRANSPARENCY_DID = "did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:"
            + IDENTIFIER_HOST + ":api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04";
    private static final String IDENTITY_TYPE = "swiyu-identity-trust-statement+jwt";
    private static final String VQPS_TYPE = "swiyu-verification-query-public-statement+jwt";
    private static final String TRUST_PROFILE = "swiss-profile-trust:1.0.0";
    private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
    private static final int MAX_STATUS_BYTES = 1024 * 1024;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final ObjectMapper mapper = new ObjectMapper();

    /** Resolve the configured signing key independently of the ES256 keys used by the trust registries. */
    TrustedWalletSigner signer(String expectedDid, String keyId)
            throws DidResolveException, DidSidekicksException, ParseException, IOException, InterruptedException {
        assertThat(keyId).startsWith(expectedDid + "#");
        try (var did = new Did(expectedDid)) {
            final var log = fetch(URI.create(did.getUrl()), IDENTIFIER_HOST, "application/jsonl+json, */*");
            return new TrustedWalletSigner(keyId, PublishedDidKeys.resolve(did, log, keyId, "verificationMethod"));
        }
    }

    TrustedWalletSigner verifierSigner(String expectedDid, String keyId)
            throws DidResolveException, DidSidekicksException, ParseException, IOException, InterruptedException {
        assertThat(keyId).startsWith(expectedDid + "#");
        try (var did = new Did(expectedDid)) {
            final var log = fetch(URI.create(did.getUrl()), IDENTIFIER_HOST, "application/jsonl+json, */*");
            return new TrustedWalletSigner(keyId, PublishedDidKeys.resolve(did, log, keyId, "authentication"));
        }
    }

    /** Verify the Identity Trust Statement and its own signed status list (not merely presence of the JWT). */
    void verifyIdentity(String compact, String subject)
            throws DidResolveException, DidSidekicksException, ParseException, JOSEException,
            IOException, InterruptedException {
        final var statement = verifyStatement(compact, TRUST_DID, IDENTITY_TYPE, subject, true);
        final var status = mapper.readTree(statement.getPayload().toString()).path("status").path("status_list");
        assertThat(status.path("idx").isIntegralNumber()).as("Identity Trust Statement status index").isTrue();
        final long index = status.path("idx").asLong();
        assertThat(index).isNotNegative();
        final var uri = URI.create(status.path("uri").asString());
        final var statusList = verifyStatement(fetch(uri, STATUS_HOST, "application/statuslist+jwt"),
                TRUST_DID, "statuslist+jwt", uri.toString(), false);
        final var list = mapper.readTree(statusList.getPayload().toString()).path("status_list");
        final int bits = list.path("bits").asInt();
        assertThat(bits).isIn(1, 2, 4, 8);
        final byte[] raw;
        try (var stream = new InflaterInputStream(new ByteArrayInputStream(
                Base64.getUrlDecoder().decode(list.path("lst").asString())))) {
            raw = stream.readNBytes(MAX_STATUS_BYTES + 1);
        }
        assertThat(raw.length).isLessThanOrEqualTo(MAX_STATUS_BYTES);
        final long bitIndex = Math.multiplyExact(index, bits);
        assertThat(bitIndex / 8).isLessThan(raw.length);
        final int value = (raw[(int) (bitIndex / 8)] >> (int) (bitIndex % 8)) & ((1 << bits) - 1);
        assertThat(value).as("Identity Trust Statement is VALID").isZero();
    }

    /** The signed Request Object must carry both statements; the query is taken from the verified vqPS. */
    TrustConfig verifyVerifierStatements(RequestObject request, String verifierDid, String scope)
            throws DidResolveException, DidSidekicksException, ParseException, JOSEException,
            IOException, InterruptedException {
        assertThat(request.getDcqlQuery()).as("Trusted request uses the scoped vqPS, not an inline query").isNull();
        assertThat(request.getScope()).isEqualTo(scope);
        final List<SignedJWT> identityStatements = new ArrayList<>();
        final List<SignedJWT> queryStatements = new ArrayList<>();
        assertThat(request.getVerifierInfo()).isNotNull();
        for (var entry : request.getVerifierInfo()) {
            assertThat(entry.getFormat()).isEqualTo("jwt");
            final var statement = SignedJWT.parse(entry.getData());
            final var type = statement.getHeader().getType();
            if (type != null && IDENTITY_TYPE.equals(type.getType())) {
                identityStatements.add(statement);
            } else if (type != null && VQPS_TYPE.equals(type.getType())) {
                queryStatements.add(statement);
            }
        }
        assertThat(identityStatements.size()).as("Exactly one Verifier Identity Trust Statement").isEqualTo(1);
        assertThat(queryStatements.size()).as("Exactly one Verification Query Public Statement").isEqualTo(1);
        verifyIdentity(identityStatements.getFirst().serialize(), verifierDid);
        final var vqps = verifyStatement(queryStatements.getFirst().serialize(), TRANSPARENCY_DID, VQPS_TYPE, verifierDid, true);
        final var claims = vqps.getJWTClaimsSet();
        final var declaredRequest = mapper.readTree(vqps.getPayload().toString()).path("request");
        assertThat(declaredRequest.path("type").asString()).isEqualTo("DCQL");
        assertThat(declaredRequest.path("scope").asString()).isEqualTo(scope);
        assertThat(declaredRequest.path("query").isObject()).isTrue();
        final var jti = UUID.fromString(claims.getJWTID());
        final var url = URI.create("https://" + TRUST_HOST + "/api/v2/verification-query-public-statement/" + jti);
        final String published = fetch(url, TRUST_HOST, "application/jwt, application/json");
        final String compact = published.startsWith("\"") ? mapper.readValue(published, String.class) : published;
        assertThat(compact.equals(vqps.serialize())).as("Embedded vqPS matches the public registry statement").isTrue();
        final String keyId = vqps.getHeader().getKeyID();
        return TrustConfig.builder().trustDid(TRANSPARENCY_DID).trustAssertKeyId(keyId)
                .trustAssertPublicJwk(resolveKey(TRANSPARENCY_DID, keyId).toJSONString()).build();
    }

    private SignedJWT verifyStatement(String compact, String anchor, String type, String subject,
                                      boolean trustStatement)
            throws DidResolveException, DidSidekicksException, ParseException, JOSEException,
            IOException, InterruptedException {
        assertThat(compact != null && !compact.isBlank()).as("Required signed statement is present").isTrue();
        final var jwt = SignedJWT.parse(compact);
        final var header = jwt.getHeader();
        assertThat(header.getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(header.getType()).isNotNull();
        assertThat(header.getType().getType()).isEqualTo(type);
        if (trustStatement) {
            assertThat(header.getCustomParam("profile_version")).isEqualTo(TRUST_PROFILE);
        }
        assertThat(jwt.verify(new ECDSAVerifier(resolveKey(anchor, header.getKeyID()))))
                .as("Statement signature matches the documented Sandbox trust anchor").isTrue();
        final var claims = jwt.getJWTClaimsSet();
        assertThat(subject.equals(claims.getSubject())).as("Statement subject matches the actor").isTrue();
        final var now = Instant.now();
        if (trustStatement) {
            assertThat(claims.getIssueTime()).isNotNull();
            assertThat(claims.getExpirationTime()).isNotNull();
        }
        if (claims.getIssueTime() != null) {
            assertThat(claims.getIssueTime().toInstant()).isBeforeOrEqualTo(now);
        }
        if (claims.getExpirationTime() != null) {
            assertThat(claims.getExpirationTime().toInstant()).isAfter(now);
        }
        return jwt;
    }

    private ECKey resolveKey(String expectedDid, String keyId)
            throws DidResolveException, DidSidekicksException, IOException, InterruptedException {
        assertThat(keyId != null && keyId.startsWith(expectedDid + "#")).as("Key belongs to the expected DID").isTrue();
        try (var did = new Did(expectedDid);
             var document = did.resolve(fetch(URI.create(did.getUrl()), IDENTIFIER_HOST, "application/jsonl+json, */*"))) {
            assertThat(expectedDid.equals(document.getId()) && !document.getDeactivated()).isTrue();
            final var key = document.getKeyByMethodId(keyId);
            assertThat(key.getKty()).isEqualTo("EC");
            assertThat(key.getCrv()).isEqualTo("P-256");
            return new ECKey.Builder(Curve.P_256, new Base64URL(key.getX()), new Base64URL(key.getY()))
                    .keyID(keyId).build();
        }
    }

    private String fetch(URI uri, String host, String accept) throws IOException, InterruptedException {
        assertThat("https".equals(uri.getScheme()) && host.equals(uri.getHost()) && uri.getUserInfo() == null
                && (uri.getPort() == -1 || uri.getPort() == 443)).as("Approved public Sandbox registry endpoint").isTrue();
        final var response = http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(20))
                .header("Accept", accept).GET().build(), HttpResponse.BodyHandlers.ofInputStream());
        try (var body = response.body()) {
            assertThat(response.statusCode()).as("Public Sandbox registry response").isEqualTo(200);
            final byte[] bytes = body.readNBytes(MAX_RESPONSE_BYTES + 1);
            assertThat(bytes.length).isLessThanOrEqualTo(MAX_RESPONSE_BYTES);
            return new String(bytes, StandardCharsets.UTF_8).strip();
        }
    }
}
