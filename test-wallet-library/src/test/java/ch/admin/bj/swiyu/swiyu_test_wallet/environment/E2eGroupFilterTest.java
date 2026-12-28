package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import org.junit.jupiter.api.Test;
import org.junit.platform.engine.DiscoverySelector;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.launcher.LauncherDiscoveryRequest;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectPackage;

class E2eGroupFilterTest {

    private static final int GROUPS = 4;
    private static final DiscoverySelector SUITE = selectPackage("ch.admin.bj.swiyu.swiyu_test_wallet");

    @Test
    void groups_whenAllGroupsAreCombined_thenEveryTestClassRunsExactlyOnce() {
        final List<Class<?>> combined = IntStream.rangeClosed(1, GROUPS)
                .mapToObj(group -> discover(new E2eGroupFilter(group, GROUPS), List.of(SUITE)))
                .flatMap(List::stream)
                .toList();

        assertThat(combined)
                .contains(E2eGroupFilterTest.class)
                .containsExactlyInAnyOrderElementsOf(discover(new E2eGroupFilter(1, 1), List.of(SUITE)));
    }

    @Test
    void group_whenSurefireDiscoversTheRemainingClassesAgain_thenNoClassIsLost() {
        final List<Class<?>> first = discover(new E2eGroupFilter(2, GROUPS), List.of(SUITE));

        final List<Class<?>> second = discover(new E2eGroupFilter(2, GROUPS),
                first.stream().map(testClass -> selectClass(testClass)).toList());

        assertThat(second)
                .containsExactlyInAnyOrderElementsOf(first);
    }

    @Test
    void cut_whenDurationsDiffer_thenConsecutiveClassesShareTheTimeAndNewClassesAreIncluded() {
        final var durations = new Properties();
        durations.setProperty("Slow", "40");

        assertThat(E2eGroupFilter.cut(List.of(Strict.class, New.class, Slow.class, StrictNew.class), durations, 2))
                .isEqualTo(Map.of(New.class, 1, Slow.class, 1, Strict.class, 2, StrictNew.class, 2));
    }

    @Test
    void group_whenOutsideTheNumberOfGroups_thenRejected() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new E2eGroupFilter(5, GROUPS));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new E2eGroupFilter(0, GROUPS));
    }

    private static List<Class<?>> discover(final E2eGroupFilter filter, final List<? extends DiscoverySelector> selectors) {
        final LauncherDiscoveryRequest request = LauncherDiscoveryRequestBuilder.request()
                .selectors(selectors)
                .filters(filter)
                .build();
        final var plan = LauncherFactory.create().discover(request);
        return plan.getRoots().stream()
                .flatMap(engine -> plan.getChildren(engine).stream())
                .<Class<?>>map(testClass -> ((ClassSource) testClass.getSource().orElseThrow()).getJavaClass())
                .toList();
    }

    private static final class New { }

    private static final class Slow { }

    @UseIssuers(IssuerVariant.STRICT)
    private static final class Strict { }

    @UseIssuers(IssuerVariant.STRICT)
    private static final class StrictNew { }
}
