"""Verify the public PDF chart helpers independently of the browser and report data."""
import unittest
from xml.etree import ElementTree

from badtoken.hydra import pdf


class PdfChartTests(unittest.TestCase):
    def test_empty_input_has_no_chart(self):
        for render in (pdf.bar_figure, pdf.stack_figure):
            self.assertEqual(render([], "No data"), "")

    def test_long_tables_repeat_accessible_captions_and_preserve_row_order(self):
        caption = 'Counts < 20 & "other"'
        for render, values in ((pdf.bar_figure, (1, 2, None, False)), (pdf.stack_figure, (1, 2, 3, 4))):
            with self.subTest(chart=render.__name__):
                rows = [(f"Row <{i}>", *values) for i in range(29)]
                charts = ElementTree.fromstring("<root>" + render(rows, caption, width=600) + "</root>")
                self.assertEqual(len(charts), 3)
                labels = []
                for figure, count in zip(charts, (14, 14, 1)):
                    svg, legend = figure
                    self.assertEqual(svg.get("width"), "600")
                    self.assertEqual(svg.get("aria-label"), caption)
                    self.assertEqual(legend.text, caption)
                    names = [node.text for node in svg.findall("{*}text") if node.text.startswith("Row")]
                    self.assertEqual(len(names), count)
                    labels.extend(names)
                self.assertEqual(labels, [row[0] for row in rows])

    def test_bar_intervals_and_unavailable_values(self):
        rows = [("Observed", 1, 4, (0.05, 0.7), True), ("Unknown", 0, 0, None, False)]
        chart = ElementTree.fromstring(pdf.bar_figure(rows, "Rates"))
        self.assertEqual(len(chart.findall(".//{*}path")), 1)
        self.assertIn("1 / 4  25%", list(chart.itertext()))
        self.assertIn("not evaluated", list(chart.itertext()))

    def test_stack_excludes_uncertain_values_from_evaluated_total(self):
        chart = ElementTree.fromstring(pdf.stack_figure([("Group", 2, 3, 4, 5)], "Outcomes"))
        self.assertIn("2 / 5 evaluated", list(chart.itertext()))
        self.assertIn("inconclusive", list(chart.itertext()))
