package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.*;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.mockito.MockedStatic;
import org.mockserver.client.MockServerClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.MockServerContainer;
import org.testcontainers.containers.PostgreSQLContainer;

import java.net.URI;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class SwiyuEnvironmentRegistryTest {

    @Test
    void issuer_whenHsmVariantIsRequestedDirectly_thenStartsSoftHsmBeforeCreatingIdentity() {
        // Given
        final EnvironmentSupportServices supportServices = mock(EnvironmentSupportServices.class);
        final GenericContainer<?> softHsm = mock(GenericContainer.class);
        final AtomicBoolean softHsmStarted = new AtomicBoolean();
        when(supportServices.softHsm()).thenAnswer(invocation -> {
            softHsmStarted.set(true);
            return softHsm;
        });
        when(supportServices.tokenDirPath()).thenReturn("hsm-token-directory");

        final IssuerRuntimeFactory issuerRuntime = mock(IssuerRuntimeFactory.class);
        final IssuerHandle expectedHandle = mock(IssuerHandle.class);
        when(issuerRuntime.start(any(IssuerRuntimeFactory.StartRequest.class))).thenReturn(expectedHandle);

        final SwiyuEnvironmentRegistry registry = registry(issuerRuntime, supportServices);
        final IssuerConfig issuerConfig = mock(IssuerConfig.class);

        try (MockedStatic<EnvironmentConfig> environmentConfig = mockStatic(EnvironmentConfig.class)) {
            environmentConfig.when(() -> EnvironmentConfig.createIssuerConfig(
                            any(URI.class),
                            eq(true),
                            eq("hsm-token-directory")
                    ))
                    .thenAnswer(invocation -> {
                        assertThat(softHsmStarted)
                                .as("SoftHSM must expose its keys before HSM identity creation")
                                .isTrue();
                        return issuerConfig;
                    });

            // When
            final IssuerHandle actualHandle = registry.issuer(IssuerVariant.HSM);

            // Then
            assertThat(actualHandle).isSameAs(expectedHandle);
            verify(supportServices).softHsm();
            verify(issuerRuntime).start(any(IssuerRuntimeFactory.StartRequest.class));
        }
    }

    @Test
    void verifier_whenHsmVariantIsRequestedDirectly_thenStartsSoftHsmBeforeCreatingIdentity() {
        // Given
        final EnvironmentSupportServices supportServices = mock(EnvironmentSupportServices.class);
        final AtomicBoolean softHsmStarted = new AtomicBoolean();
        when(supportServices.softHsm()).thenAnswer(invocation -> {
            softHsmStarted.set(true);
            return mock(GenericContainer.class);
        });
        final SwiyuEnvironmentRegistry registry = registry(mock(IssuerRuntimeFactory.class), supportServices);
        final VerifierConfig config = mock(VerifierConfig.class);

        try (MockedStatic<VerifierConfig> identities = mockStatic(VerifierConfig.class)) {
            identities.when(() -> VerifierConfig.createHsmVerifierConfig(any(URI.class))).thenAnswer(invocation -> {
                assertThat(softHsmStarted)
                        .as("SoftHSM must be initialized before publishing its Verifier keys")
                        .isTrue();
                return config;
            });

            // When
            registry.verifier(VerifierVariant.HSM);

            // Then
            identities.verify(() -> VerifierConfig.createHsmVerifierConfig(any(URI.class)));
            verify(supportServices).softHsm();
        }
    }

    private static SwiyuEnvironmentRegistry registry(
            final IssuerRuntimeFactory issuerRuntime,
            final EnvironmentSupportServices supportServices) {
        return new SwiyuEnvironmentRegistry(
                mock(PostgreSQLContainer.class),
                mock(MockServerContainer.class),
                mock(MockServerClient.class),
                mock(MockServices.class),
                mock(TrustConfig.class),
                mock(MockAttestationAuthority.class),
                new IssuerImageConfig(),
                new VerifierImageConfig(),
                issuerRuntime,
                mock(VerifierRuntimeFactory.class),
                supportServices
        );
    }

    @Test
    void ensureStarted_whenEnvironmentStarts_thenResetsMockServerCallbackRoutesBeforeRegisteringTp2Routes() {
        // Given
        final PostgreSQLContainer<?> database = mock(PostgreSQLContainer.class);
        when(database.isRunning()).thenReturn(true);
        final MockServerContainer mockServer = mock(MockServerContainer.class);
        when(mockServer.isRunning()).thenReturn(true);
        final MockServerClient mockServerClient = mock(MockServerClient.class);
        final MockServices mockServices = mock(MockServices.class);
        final TrustConfig trustConfig = mock(TrustConfig.class);
        final IssuerRuntimeFactory issuerRuntime = mock(IssuerRuntimeFactory.class);
        final VerifierRuntimeFactory verifierRuntime = mock(VerifierRuntimeFactory.class);
        final EnvironmentSupportServices supportServices = mock(EnvironmentSupportServices.class);

        final GenericContainer<?> issuerContainer = mock(GenericContainer.class);
        when(issuerContainer.isRunning()).thenReturn(true);
        final GenericContainer<?> verifierContainer = mock(GenericContainer.class);
        when(verifierContainer.isRunning()).thenReturn(true);
        final IssuerConfig issuerConfig = mock(IssuerConfig.class);
        final VerifierConfig verifierConfig = mock(VerifierConfig.class);
        final IssuerHandle issuerHandle = mock(IssuerHandle.class);
        doReturn(issuerContainer).when(issuerHandle).container();
        when(issuerHandle.config()).thenReturn(issuerConfig);
        final VerifierHandle verifierHandle = mock(VerifierHandle.class);
        doReturn(verifierContainer).when(verifierHandle).container();
        when(verifierHandle.config()).thenReturn(verifierConfig);
        when(issuerRuntime.start(any(IssuerRuntimeFactory.StartRequest.class))).thenReturn(issuerHandle);
        when(verifierRuntime.start(any(VerifierRuntimeFactory.StartRequest.class))).thenReturn(verifierHandle);

        final SwiyuEnvironmentRegistry registry = new SwiyuEnvironmentRegistry(
                database,
                mockServer,
                mockServerClient,
                mockServices,
                trustConfig,
                mock(MockAttestationAuthority.class),
                new IssuerImageConfig(),
                new VerifierImageConfig(),
                issuerRuntime,
                verifierRuntime,
                supportServices
        );
        final SwiyuEnvironmentSelection selection = new SwiyuEnvironmentSelection(
                Set.of(IssuerVariant.DEFAULT),
                Set.of(VerifierVariant.DEFAULT),
                false,
                false
        );

        // When
        registry.ensureStarted(selection);

        // Then
        final InOrder order = inOrder(mockServices, issuerRuntime, verifierRuntime);
        order.verify(mockServices).resetMockServerRoutes(mockServerClient);
        order.verify(issuerRuntime).start(any(IssuerRuntimeFactory.StartRequest.class));
        order.verify(verifierRuntime).start(any(VerifierRuntimeFactory.StartRequest.class));
        order.verify(mockServices).registerTp2Routes(mockServerClient, issuerConfig, verifierConfig, trustConfig);
    }
}
