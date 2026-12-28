package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.stream.Stream;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.toList;

/**
 * Combines the reports of all E2E groups of a CI run: one Xray report, the class durations and a job summary.
 *
 * <p>It only uses the JDK, so that CI can run this file without a Maven build: {@code java E2eReport.java
 * <directory with one sub-directory per group> <number of groups> <output directory> <summary file>}.
 */
public final class E2eReport {

    static final String XRAY_REPORT = "TEST-junit-jupiter.xml";
    static final String DURATIONS = "e2e-class-durations.properties";
    private static final String DURATION = "time";
    private static final List<String> COUNTERS = List.of("tests", "skipped", "failures", "errors");
    private static final int SLOWEST = 15;

    private E2eReport() { }

    public static void main(final String[] args)
            throws IOException, ParserConfigurationException, SAXException, TransformerException {
        combine(Path.of(args[0]), Integer.parseInt(args[1]), Path.of(args[2]), Path.of(args[3]));
    }

    static void combine(final Path reports, final int groups, final Path output, final Path summary)
            throws IOException, ParserConfigurationException, SAXException, TransformerException {
        Files.createDirectories(output);
        final List<ClassDuration> durations = classDurations(reports);
        Files.write(summary, summary(durations), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        Files.write(output.resolve(DURATIONS), durations.stream()
                .map(entry -> entry.name() + "=" + Math.max(1, Math.round(entry.seconds())))
                .toList());
        final List<Path> xrayReports = find(reports, file -> file.endsWith(XRAY_REPORT));
        if (!xrayReports.isEmpty()) {
            mergeXray(xrayReports, output.resolve(XRAY_REPORT));
        }
        if (xrayReports.size() != groups) {
            throw new IllegalStateException("Incomplete E2E report: %d of %d groups have an Xray report"
                    .formatted(xrayReports.size(), groups));
        }
    }

    private static void mergeXray(final List<Path> files, final Path output)
            throws IOException, ParserConfigurationException, SAXException, TransformerException {
        final Document merged = parse(files.getFirst());
        final Element suite = merged.getDocumentElement();
        for (final Path file : files.subList(1, files.size())) {
            final Element other = parse(file).getDocumentElement();
            final Node afterLastCase = afterLastCase(suite);
            for (final Node testCase : testCases(other)) {
                suite.insertBefore(merged.importNode(testCase, true), afterLastCase);
            }
            for (final String counter : COUNTERS) {
                suite.setAttribute(counter, String.valueOf(number(suite, counter) + number(other, counter)));
            }
            suite.setAttribute(DURATION, String.valueOf(Math.round((seconds(suite) + seconds(other)) * 1000) / 1000.0));
        }
        TransformerFactory.newInstance().newTransformer()
                .transform(new DOMSource(merged), new StreamResult(output.toFile()));
    }

    private static Node afterLastCase(final Element suite) {
        final List<Node> testCases = testCases(suite);
        return testCases.isEmpty() ? null : testCases.getLast().getNextSibling();
    }

    private static List<Node> testCases(final Element suite) {
        final NodeList children = suite.getElementsByTagName("testcase");
        final List<Node> testCases = new ArrayList<>();
        for (int index = 0; index < children.getLength(); index++) {
            testCases.add(children.item(index));
        }
        return testCases;
    }

    /** The slowest class comes first. */
    private static List<ClassDuration> classDurations(final Path reports)
            throws IOException, ParserConfigurationException, SAXException {
        final List<ClassDuration> durations = new ArrayList<>();
        for (final Path file : find(reports, file -> file.getParent().endsWith("surefire-reports"))) {
            final Element suite = parse(file).getDocumentElement();
            final String name = suite.getAttribute("name");
            final String group = reports.relativize(file).getName(0).toString();
            durations.add(new ClassDuration(name.substring(name.lastIndexOf('.') + 1),
                    group.substring(group.lastIndexOf('-') + 1), number(suite, "tests"), seconds(suite)));
        }
        durations.sort(Comparator.comparingDouble(ClassDuration::seconds).reversed().thenComparing(ClassDuration::name));
        return durations;
    }

    private static List<String> summary(final List<ClassDuration> durations) {
        final List<String> lines = new ArrayList<>(List.of(
                "## E2E test duration", "", "| Group | Classes | Duration |", "| --- | --- | --- |"));
        durations.stream().collect(groupingBy(ClassDuration::group, TreeMap::new, toList()))
                .forEach((group, classes) -> lines.add(totalRow(group, classes)));
        lines.add(totalRow("All", durations));
        lines.addAll(List.of("", "### Slowest test classes", "",
                "| Test class | Group | Tests | Duration |", "| --- | --- | --- | --- |"));
        durations.stream().limit(SLOWEST)
                .map(entry -> "| %s | %s | %d | %s |"
                        .formatted(entry.name(), entry.group(), entry.tests(), minutes(entry.seconds())))
                .forEach(lines::add);
        return lines;
    }

    private static String totalRow(final String group, final List<ClassDuration> classes) {
        return "| %s | %d | %s |".formatted(group, classes.size(),
                minutes(classes.stream().mapToDouble(ClassDuration::seconds).sum()));
    }

    private static String minutes(final double seconds) {
        return "%d min %02d s".formatted((int) seconds / 60, (int) seconds % 60);
    }

    private static List<Path> find(final Path reports, final Predicate<Path> wanted) throws IOException {
        try (Stream<Path> files = Files.walk(reports)) {
            return files.filter(file -> file.getFileName().toString().matches("TEST-.*\\.xml"))
                    .filter(wanted)
                    .sorted()
                    .toList();
        }
    }

    private static Document parse(final Path file) throws IOException, ParserConfigurationException, SAXException {
        return DocumentBuilderFactory.newDefaultNSInstance().newDocumentBuilder().parse(file.toFile());
    }

    private static int number(final Element suite, final String attribute) {
        return Integer.parseInt(suite.getAttribute(attribute));
    }

    /** JUnit reports write 1234.5 seconds as "1,234.5". */
    private static double seconds(final Element suite) {
        return Double.parseDouble(suite.getAttribute(DURATION).replace(",", ""));
    }

    private record ClassDuration(String name, String group, int tests, double seconds) { }
}
