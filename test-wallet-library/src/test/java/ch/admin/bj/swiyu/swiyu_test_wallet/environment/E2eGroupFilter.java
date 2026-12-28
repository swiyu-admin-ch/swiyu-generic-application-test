package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import org.junit.platform.commons.annotation.Testable;
import org.junit.platform.commons.support.AnnotationSupport;
import org.junit.platform.commons.support.HierarchyTraversalMode;
import org.junit.platform.commons.support.ReflectionSupport;
import org.junit.platform.engine.FilterResult;
import org.junit.platform.engine.TestDescriptor;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.launcher.PostDiscoveryFilter;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * Runs one group of the E2E classes, so that several CI jobs can share the suite: {@code -De2e.group=1 -De2e.groups=4}.
 * Without these properties every class runs.
 *
 * <p>The groups are always cut from all compiled test classes, never from the classes of the current discovery:
 * Surefire discovers the suite twice, and the second time only with the classes that are left. The order of
 * {@link EnvironmentClassOrderer} is kept, so that a group can still reuse its containers.
 */
public final class E2eGroupFilter implements PostDiscoveryFilter {

    private static final String DURATIONS = "/e2e-class-durations.properties";
    private static final String UNKNOWN_DURATION = "10";

    private final int group;
    private final int groups;
    private Map<Class<?>, Integer> groupByClass;

    public E2eGroupFilter() {
        this(Integer.getInteger("e2e.group", 1), Integer.getInteger("e2e.groups", 1));
    }

    E2eGroupFilter(final int group, final int groups) {
        if (group < 1 || group > groups) {
            throw new IllegalArgumentException("e2e.group must be between 1 and e2e.groups (%d), but is %d"
                    .formatted(groups, group));
        }
        this.group = group;
        this.groups = groups;
    }

    @Override
    public FilterResult apply(final TestDescriptor descriptor) {
        final Class<?> testClass = topLevelClass(descriptor);
        if (groups == 1 || testClass == null) {
            return FilterResult.included("Not limited to a group");
        }
        if (groupByClass == null) {
            groupByClass = cut(testClassesNextTo(testClass), recordedDurations(), groups);
        }
        // A class that the lookup does not know runs with every group rather than with none.
        final int groupOfClass = groupByClass.getOrDefault(testClass, group);
        return FilterResult.includedIf(groupOfClass == group, () -> "In this group", () -> "In group " + groupOfClass);
    }

    /** JUnit asks for every test method and nested class, and all of them belong to the group of their outer class. */
    private static Class<?> topLevelClass(final TestDescriptor descriptor) {
        Class<?> testClass = null;
        for (TestDescriptor current = descriptor; current != null; current = current.getParent().orElse(null)) {
            if (current.getSource().orElse(null) instanceof ClassSource source) {
                testClass = source.getJavaClass();
            }
        }
        return testClass;
    }

    /** Assigns consecutive classes to groups of similar duration. The durations never decide whether a class runs. */
    static Map<Class<?>, Integer> cut(final List<Class<?>> classes, final Properties durations, final int groups) {
        final List<Class<?>> ordered = classes.stream().sorted(EnvironmentClassOrderer.CLASS_ORDER).toList();
        final double total = ordered.stream().mapToInt(testClass -> seconds(testClass, durations)).sum();
        final Map<Class<?>, Integer> groupByClass = new HashMap<>();
        int before = 0;
        for (final Class<?> testClass : ordered) {
            final int seconds = seconds(testClass, durations);
            groupByClass.put(testClass, 1 + (int) ((before + seconds / 2.0) * groups / total));
            before += seconds;
        }
        return groupByClass;
    }

    private static int seconds(final Class<?> testClass, final Properties durations) {
        return Integer.parseInt(durations.getProperty(testClass.getSimpleName(), UNKNOWN_DURATION));
    }

    private static List<Class<?>> testClassesNextTo(final Class<?> testClass) {
        final URI root = URI.create(testClass.getProtectionDomain().getCodeSource().getLocation().toString());
        return ReflectionSupport.findAllClassesInClasspathRoot(root, E2eGroupFilter::isTestClass, name -> true);
    }

    private static boolean isTestClass(final Class<?> candidate) {
        return candidate.getEnclosingClass() == null
                && !Modifier.isAbstract(candidate.getModifiers())
                && !ReflectionSupport.findMethods(candidate,
                        method -> AnnotationSupport.isAnnotated(method, Testable.class),
                        HierarchyTraversalMode.TOP_DOWN).isEmpty();
    }

    private static Properties recordedDurations() {
        final Properties durations = new Properties();
        try (InputStream file = E2eGroupFilter.class.getResourceAsStream(DURATIONS)) {
            if (file != null) {
                durations.load(file);
            }
        } catch (final IOException e) {
            throw new UncheckedIOException(e);
        }
        return durations;
    }
}
