package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withResourceNotFound;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class WalletMetadataTest {

    private static final String ISSUER = "https://issuer.example/tenant";
    private static final String CONFIGURATION = "employee";
    private static final String CREDENTIAL_METADATA = """
            {
              "credential_issuer": "https://issuer.example/tenant",
              "credential_configurations_supported": {
                 "employee": {"format":"dc+sd-jwt","vct":"urn:example:employee"},
                 "identity": {"format":"dc+sd-jwt","vct":"urn:example:identity"}
              }
            }
            """;

    @Test
    void metadata_whenOnlyInsertedDiscoveryIsAvailable_thenWalletUsesOfferedConfiguration() {
        final var builder = RestClient.builder();
        final var server = MockRestServiceServer.bindTo(builder).build();
        final var wallet = new Wallet(builder.build(), new ServiceLocationContext("localhost", "8443"), null);
        final var entry = entry(wallet);
        server.expect(requestTo("https://localhost:8443/tenant/.well-known/openid-credential-issuer"))
                .andRespond(withResourceNotFound());
        server.expect(requestTo("https://localhost:8443/.well-known/openid-credential-issuer/tenant"))
                .andRespond(withSuccess(CREDENTIAL_METADATA, MediaType.APPLICATION_JSON));

        entry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(entry));
        entry.setCredentialConfigurationSupported();

        assertThat(entry.getIssuerMetadata().getCredentialIssuer())
                .isEqualTo(ISSUER);
        assertThat(entry.getCredentialConfigurationSupported().get("vct").getAsString())
                .isEqualTo("urn:example:employee");
        server.verify();
    }

    @Test
    void metadata_whenSignedByTrustedFixture_thenWalletUsesVerifiedIssuerAndAuthorizationServerMetadata() throws Exception {
        final var builder = RestClient.builder();
        final var server = MockRestServiceServer.bindTo(builder).build();
        final var wallet = new Wallet(builder.build(), new ServiceLocationContext("localhost", "8443"), null);
        final var key = new ECKeyGenerator(Curve.P_256).keyID("did:example:issuer#assertion").generate();
        wallet.setSignedMetadataPreferred(true);
        wallet.setTrustedIssuerMetadataSigner(new TrustedWalletSigner(key.getKeyID(), key.toECPublicKey()));
        final var entry = entry(wallet);
        final var signer = new ECDSASigner(key);
        final var header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("openidvci-issuer-metadata+jwt"))
                .customParam("profile_version", "swiss-profile-issuance:1.0.0")
                .keyID(key.getKeyID()).build();
        final var serverMetadata = new SignedJWT(header, new JWTClaimsSet.Builder()
                .subject(ISSUER).issueTime(Date.from(Instant.now()))
                .claim("issuer", ISSUER).claim("token_endpoint", ISSUER + "/token").build());
        serverMetadata.sign(signer);
        final var issuerMetadata = new SignedJWT(header, new JWTClaimsSet.Builder()
                .subject(ISSUER).issueTime(Date.from(Instant.now()))
                .claim("credential_issuer", ISSUER)
                .claim("credential_configurations_supported",
                        Map.of(CONFIGURATION, Map.of("format", "dc+sd-jwt", "vct", "urn:example:employee")))
                .build());
        issuerMetadata.sign(signer);
        server.expect(requestTo("https://localhost:8443/tenant/.well-known/openid-configuration"))
                .andRespond(withSuccess(serverMetadata.serialize(), MediaType.parseMediaType("application/jwt")));
        server.expect(requestTo("https://localhost:8443/tenant/.well-known/openid-credential-issuer"))
                .andRespond(withSuccess(issuerMetadata.serialize(), MediaType.parseMediaType("application/jwt")));

        entry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(entry));
        entry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(entry));
        entry.setCredentialConfigurationSupported();

        assertThat(entry.getIssuerTokenUri())
                .isEqualTo(URI.create(ISSUER + "/token"));
        assertThat(entry.getIssuerMetadata().getCredentialIssuer())
                .isEqualTo(ISSUER);
        assertThat(entry.getCredentialConfigurationSupported().get("vct").getAsString())
                .isEqualTo("urn:example:employee");
        server.verify();
    }

    private static WalletBatchEntry entry(Wallet wallet) {
        final var offer = """
                {"credential_issuer":"%s","credential_configuration_ids":["%s"],
                 "grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"synthetic-code"}}}
                """.formatted(ISSUER, CONFIGURATION);
        final var entry = wallet.createWalletBatchEntry();
        entry.receiveDeepLinkAndValidateIt(URI.create("swiyu://?credential_offer="
                + URLEncoder.encode(offer, StandardCharsets.UTF_8)));
        return entry;
    }
}
