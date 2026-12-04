package com.thecyberseal.indianpii;

import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** The "Indian PII" suite tab: a de-duplicated table of findings. */
final class PiiTab {

    private static final String[] COLUMNS = {"Time", "Host", "Path", "Type", "Value", "Confidence"};
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final MontoyaApi api;
    private final JPanel panel = new JPanel(new BorderLayout());
    private final DefaultTableModel model = new DefaultTableModel(COLUMNS, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JCheckBox maskBox = new JCheckBox("Mask values", true);
    private final JCheckBox highlightBox = new JCheckBox("Highlight in Proxy history", true);
    private final JLabel countLabel = new JLabel("0 findings");

    /** Raw rows (unmasked values) so masking can be toggled and CSV exported. */
    private final List<String[]> rows = new ArrayList<>();
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private volatile boolean highlight = true;

    PiiTab(MontoyaApi api) {
        this.api = api;

        JTable table = new JTable(model);
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);

        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());
        JButton export = new JButton("Export CSV");
        export.addActionListener(e -> exportCsv());
        maskBox.addActionListener(e -> refreshTable());
        highlightBox.addActionListener(e -> highlight = highlightBox.isSelected());

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT));
        top.add(maskBox);
        top.add(highlightBox);
        top.add(clear);
        top.add(export);
        top.add(Box.createHorizontalStrut(16));
        top.add(countLabel);

        JLabel credit = new JLabel("  Indian PII Detector by TheCyberSeal - https://www.thecyberseal.com/");
        credit.setFont(credit.getFont().deriveFont(Font.PLAIN, 11f));

        panel.add(top, BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        panel.add(credit, BorderLayout.SOUTH);
        api.userInterface().applyThemeToComponent(panel);
    }

    Component getComponent() {
        return panel;
    }

    boolean highlightEnabled() {
        return highlight;
    }

    /** Called from proxy threads; dedupes and pushes new rows to the Swing thread. */
    void addFindings(String url, List<PiiDetector.Finding> findings) {
        String host;
        String path;
        try {
            java.net.URI uri = java.net.URI.create(url);
            host = uri.getHost() == null ? "" : uri.getHost();
            path = uri.getRawPath() == null ? "/" : uri.getRawPath();
        } catch (Exception e) {
            host = "";
            path = url;
        }

        List<String[]> fresh = new ArrayList<>();
        for (PiiDetector.Finding f : findings) {
            String key = host + path + "|" + f.type + "|" + f.value;
            if (seen.add(key)) {
                fresh.add(new String[]{
                        LocalTime.now().format(TIME), host, path, f.type.label, f.value,
                        f.type.strong ? "Firm" : "Tentative"});
            }
        }
        if (fresh.isEmpty()) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            for (String[] r : fresh) {
                rows.add(r);
                model.addRow(display(r));
            }
            countLabel.setText(rows.size() + " findings");
        });
    }

    void clear() {
        seen.clear();
        SwingUtilities.invokeLater(() -> {
            rows.clear();
            model.setRowCount(0);
            countLabel.setText("0 findings");
        });
    }

    private Object[] display(String[] r) {
        Object[] d = r.clone();
        if (maskBox.isSelected()) {
            d[4] = PiiDetector.mask(r[4]);
        }
        return d;
    }

    private void refreshTable() {
        model.setRowCount(0);
        for (String[] r : rows) {
            model.addRow(display(r));
        }
    }

    private void exportCsv() {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("indian-pii-findings.csv"));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        List<String[]> snapshot = new ArrayList<>(rows);
        boolean mask = maskBox.isSelected();
        new Thread(() -> {
            try (PrintWriter w = new PrintWriter(file, StandardCharsets.UTF_8)) {
                w.println(String.join(",", COLUMNS));
                for (String[] r : snapshot) {
                    String[] out = r.clone();
                    if (mask) {
                        out[4] = PiiDetector.mask(r[4]);
                    }
                    StringBuilder line = new StringBuilder();
                    for (int i = 0; i < out.length; i++) {
                        if (i > 0) {
                            line.append(',');
                        }
                        line.append('"').append(out[i].replace("\"", "\"\"")).append('"');
                    }
                    w.println(line);
                }
                api.logging().logToOutput("Exported " + snapshot.size() + " findings to " + file);
            } catch (Exception ex) {
                api.logging().logToError("CSV export failed: " + ex);
            }
        }, "indian-pii-export").start();
    }
}
