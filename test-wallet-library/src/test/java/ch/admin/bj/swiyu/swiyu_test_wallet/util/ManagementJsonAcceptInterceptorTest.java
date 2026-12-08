package ch.admin.bj.swiyu.swiyu_test_wallet.util;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class ManagementJsonAcceptInterceptorTest {

    @Test
    void managementRequest_whenGeneratedClientUsesWildcard_thenJsonIsRequested() {
        final var builder = RestClient.builder().requestInterceptor(new ManagementJsonAcceptInterceptor());
        final var server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("https://management.example/credentials"))
                .andExpect(header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE))
                .andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));

        builder.build().get().uri("https://management.example/credentials")
                .accept(MediaType.ALL).retrieve().body(String.class);

        server.verify();
    }

    @Test
    void managementRequest_whenAnExplicitMediaTypeIsRequested_thenItIsPreserved() {
        final var builder = RestClient.builder().requestInterceptor(new ManagementJsonAcceptInterceptor());
        final var server = MockRestServiceServer.bindTo(builder).build();
        final var mediaType = MediaType.parseMediaType("application/jwt");
        server.expect(requestTo("https://management.example/metadata"))
                .andExpect(header(HttpHeaders.ACCEPT, mediaType.toString()))
                .andRespond(withSuccess("synthetic", mediaType));

        builder.build().get().uri("https://management.example/metadata")
                .accept(mediaType).retrieve().body(String.class);

        server.verify();
    }
}
