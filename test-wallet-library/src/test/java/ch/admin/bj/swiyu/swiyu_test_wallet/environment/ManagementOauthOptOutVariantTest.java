package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerImageConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierImageConfig;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A component without an Authorization Server must opt out of OAuth explicitly, otherwise the product refuses to start. A
 * component with one must keep the product default, otherwise its tests would check a protection the test environment set.
 */
class ManagementOauthOptOutVariantTest {

    @ParameterizedTest
    @EnumSource(value = IssuerVariant.class, mode = EnumSource.Mode.MATCH_NONE, names = "MANAGEMENT_.*")
    void issuerVariant_whenItHasNoAuthorizationServer_thenOptsOutOfOauth(final IssuerVariant variant) {
        final var config = variant.imageConfig(new IssuerImageConfig());

        assertThat(config.getManagementOauthEnabled()).isFalse();
        assertThat(config.getMonitoringOauthEnabled()).isFalse();
    }

    @ParameterizedTest
    @EnumSource(value = IssuerVariant.class, mode = EnumSource.Mode.MATCH_ALL, names = "MANAGEMENT_.*")
    void issuerVariant_whenItHasAnAuthorizationServer_thenKeepsTheProductDefault(final IssuerVariant variant) {
        final var config = variant.imageConfig(new IssuerImageConfig());

        assertThat(config.getManagementOauthEnabled()).isNull();
        assertThat(config.getMonitoringOauthEnabled()).isNull();
    }

    @ParameterizedTest
    @EnumSource(value = VerifierVariant.class, mode = EnumSource.Mode.MATCH_NONE, names = "MANAGEMENT_.*")
    void verifierVariant_whenItHasNoAuthorizationServer_thenOptsOutOfOauth(final VerifierVariant variant) {
        final var config = variant.imageConfig(new VerifierImageConfig());

        assertThat(config.getManagementOauthEnabled()).isFalse();
        assertThat(config.getMonitoringOauthEnabled()).isFalse();
    }

    @ParameterizedTest
    @EnumSource(value = VerifierVariant.class, mode = EnumSource.Mode.MATCH_ALL, names = "MANAGEMENT_.*")
    void verifierVariant_whenItHasAnAuthorizationServer_thenKeepsTheProductDefault(final VerifierVariant variant) {
        final var config = variant.imageConfig(new VerifierImageConfig());

        assertThat(config.getManagementOauthEnabled()).isNull();
        assertThat(config.getMonitoringOauthEnabled()).isNull();
    }
}
