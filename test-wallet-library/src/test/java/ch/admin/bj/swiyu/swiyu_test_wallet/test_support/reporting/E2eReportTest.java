package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

class E2eReportTest {

    private static final String XRAY_GROUP_1 = """
            <testsuite name="JUnit Jupiter" tests="2" skipped="0" failures="1" errors="0" time="12.5">
            <testcase classname="a.FirstTest" name="passes"><properties>
            <property name="test_key" value="EIDOMNI-1"/></properties></testcase>
            <testcase classname="a.FirstTest" name="fails"><failure message="boom"/></testcase>
            <system-out>unique-id</system-out></testsuite>""";
    private static final String XRAY_GROUP_2 = """
            <testsuite name="JUnit Jupiter" tests="1" skipped="1" failures="0" errors="0" time="1,003">
            <testcase classname="b.SecondTest" name="skipped"><skipped/></testcase></testsuite>""";

    @TempDir
    private Path directory;
    private Path reports;
    private Path output;
    private Path summary;

    @BeforeEach
    void createReportDirectory() throws IOException {
        reports = Files.createDirectory(directory.resolve("reports"));
        output = directory.resolve("output");
        summary = Files.writeString(directory.resolve("summary.md"), "Existing summary\n");
    }

    @Test
    void xrayReport_whenAllGroupsHaveOne_thenEveryResultIsKept() throws Exception {
        write("e2e-group-1/TEST-junit-jupiter.xml", XRAY_GROUP_1);
        write("e2e-group-2/TEST-junit-jupiter.xml", XRAY_GROUP_2);

        E2eReport.combine(reports, 2, output, summary);

        assertThat(output.resolve(E2eReport.XRAY_REPORT))
                .content()
                .contains("tests=\"3\"", "skipped=\"1\"", "failures=\"1\"", "errors=\"0\"", "time=\"1015.5\"")
                .containsSubsequence("name=\"passes\"", "value=\"EIDOMNI-1\"", "name=\"fails\"", "message=\"boom\"",
                        "name=\"skipped\"", "unique-id");
    }

    @Test
    void xrayReport_whenAGroupIsMissing_thenFailAndKeepTheAvailableResults() throws Exception {
        write("e2e-group-1/TEST-junit-jupiter.xml", XRAY_GROUP_1);

        assertThatIllegalStateException()
                .isThrownBy(() -> E2eReport.combine(reports, 2, output, summary))
                .withMessageContaining("1 of 2 groups");
        assertThat(output.resolve(E2eReport.XRAY_REPORT))
                .content()
                .contains("tests=\"2\"");
    }

    @Test
    void xrayReport_whenNoGroupHasOne_thenFail() {
        assertThatIllegalStateException()
                .isThrownBy(() -> E2eReport.combine(reports, 2, output, summary));
        assertThat(output.resolve(E2eReport.XRAY_REPORT))
                .doesNotExist();
    }

    @Test
    void durations_whenReportsAreCombined_thenSummaryListsGroupTotalsAndSlowestClasses() throws Exception {
        write("e2e-group-1/TEST-junit-jupiter.xml", XRAY_GROUP_1);
        write("e2e-group-1/surefire-reports/TEST-a.FirstTest.xml",
                "<testsuite name=\"a.FirstTest\" tests=\"2\" time=\"61.4\"/>");
        write("e2e-group-2/TEST-junit-jupiter.xml", XRAY_GROUP_2);
        write("e2e-group-2/surefire-reports/TEST-b.SecondTest.xml",
                "<testsuite name=\"b.SecondTest\" tests=\"1\" time=\"1,000.6\"/>");
        write("e2e-group-2/surefire-reports/TEST-b.QuickTest.xml",
                "<testsuite name=\"b.QuickTest\" tests=\"1\" time=\"0.1\"/>");

        E2eReport.combine(reports, 2, output, summary);

        assertThat(Files.readAllLines(summary))
                .startsWith("Existing summary")
                .containsSubsequence("| 1 | 1 | 1 min 01 s |", "| 2 | 2 | 16 min 40 s |", "| All | 3 | 17 min 42 s |")
                .endsWith("| SecondTest | 2 | 1 | 16 min 40 s |", "| FirstTest | 1 | 2 | 1 min 01 s |",
                        "| QuickTest | 2 | 1 | 0 min 00 s |");
        assertThat(output.resolve(E2eReport.DURATIONS))
                .hasContent("SecondTest=1001\nFirstTest=61\nQuickTest=1\n");
    }

    private void write(final String path, final String content) throws IOException {
        final Path file = reports.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }
}
