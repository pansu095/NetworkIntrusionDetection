import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

public class Dashboard extends Application {

    private final Label totalPackets = new Label("0");
    private final Label tcpPackets = new Label("0");
    private final Label udpPackets = new Label("0");
    private final Label icmpPackets = new Label("0");
    private final Label arpPackets = new Label("0");
    private final Label otherPackets = new Label("0");

    // Share-of-traffic label and bar for each of the six cards
    private final Label[] shareLabels = new Label[6];
    private final ProgressBar[] shareBars = new ProgressBar[6];

    private final Label lastAnalysis = new Label("Not available");

    private final Label alertCount = new Label("0 events");

    private final TableView<Alert> alertTable = new TableView<>();

    private final ObservableList<Alert> allAlerts =
        FXCollections.observableArrayList();

    private final ComboBox<String> severityFilter =
        new ComboBox<>();

    private final TextField alertSearch = new TextField();

    // Alert details panel
    private final Label detailType = new Label("Select an alert");
    private final Label detailSeverity = new Label("—");
    private final Label detailSource = new Label("—");
    private final Label detailDestination = new Label("—");
    private final Label detailMessage = new Label("Select an alert from the table to view its details.");
    private final Label detailTimestamp = new Label("—");

    private PieChart protocolChart;
    private BarChart<String, Number> trafficChart;
    private PieChart severityChart;

    // Live capture controls
    private LiveCaptureService liveCaptureService;

    private final ComboBox<PcapNetworkInterface> adapterComboBox =
        new ComboBox<>();

    private final Label captureStatusLabel =
        new Label("Capture inactive");

    private final Button startCaptureButton =
        new Button("▶ Start Capture");

    private final Button stopCaptureButton =
        new Button("■ Stop Capture");

    private final DateTimeFormatter formatter =
        DateTimeFormatter.ofPattern("dd MMM yyyy, HH:mm:ss");

    
    // Palette
    private final String background = "#0d1522";
    private final String panel = "#152033";
    private final String panelRaised = "#1a2840";
    private final String border = "#26364d";
    private final String textColor = "#e8eef7";
    private final String muted = "#8a9bb3";
    private final String accent = "#38bdf8";

    // Protocol colors (match the stat cards)
    private static final String[] PROTOCOL_NAMES =
        { "TCP", "UDP", "ICMP", "ARP", "Other" };
    private static final String[] PROTOCOL_COLORS =
        { "#34d399", "#a78bfa", "#fb923c", "#2dd4bf", "#94a3b8" };

    private final String fontFamily =
        "-fx-font-family: 'Segoe UI', 'Inter', 'Helvetica Neue', Arial, sans-serif;";

    private Label dashboardMenu;
    private Label trafficMenu;
    private Label alertsMenu;
    private Label aboutMenu;
    private Label activeMenu;

    // Shared stylesheet: table, scrollbars, progress bars, charts
    private static final String CSS = """
        .scroll-pane,
        .scroll-pane > .viewport {
            -fx-background-color: #0d1522;
        }
        .scroll-pane { -fx-padding: 0; }
        .scroll-pane > .corner { -fx-background-color: transparent; }

        .scroll-bar { -fx-background-color: transparent; -fx-padding: 2; }
        .scroll-bar:vertical { -fx-pref-width: 12; }
        .scroll-bar .track,
        .scroll-bar .track-background {
            -fx-background-color: transparent;
            -fx-border-color: transparent;
        }
        .scroll-bar .thumb {
            -fx-background-color: #2d4160;
            -fx-background-radius: 6;
            -fx-background-insets: 0;
        }
        .scroll-bar .thumb:hover { -fx-background-color: #3d5680; }
        .scroll-bar .increment-button,
        .scroll-bar .decrement-button {
            -fx-padding: 0;
            -fx-background-color: transparent;
        }
        .scroll-bar .increment-arrow,
        .scroll-bar .decrement-arrow {
            -fx-shape: " ";
            -fx-padding: 0;
        }

        .table-view {
            -fx-background-color: transparent;
            -fx-background-insets: 0;
            -fx-padding: 0;
            -fx-control-inner-background: #152033;
            -fx-table-cell-border-color: transparent;
            -fx-focus-color: transparent;
            -fx-faint-focus-color: transparent;
        }
        .table-view .column-header-background {
            -fx-background-color: #0f1a2c;
            -fx-background-radius: 8 8 0 0;
        }
        .table-view .column-header,
        .table-view .filler {
            -fx-background-color: transparent;
            -fx-size: 40;
            -fx-border-color: transparent transparent #26364d transparent;
            -fx-padding: 0 0 0 4;
        }
        .table-view .column-header .label {
            -fx-text-fill: #8a9bb3;
            -fx-font-size: 11px;
            -fx-font-weight: bold;
            -fx-alignment: CENTER-LEFT;
        }
        .table-view .column-resize-line { -fx-background-color: transparent; }
        .table-view .column-drag-header { -fx-background-color: transparent; }

        .table-row-cell {
            -fx-background-color: transparent;
            -fx-border-color: transparent transparent #1f2f46 transparent;
            -fx-border-width: 0 0 1 0;
        }
        .table-row-cell:odd { -fx-background-color: #131d2f; }
        .table-row-cell:hover { -fx-background-color: #1c2c45; }
        .table-row-cell:selected { -fx-background-color: #17496b; }

        .table-cell {
            -fx-text-fill: #e8eef7;
            -fx-font-size: 12.5px;
            -fx-alignment: CENTER-LEFT;
            -fx-padding: 0 0 0 12;
            -fx-border-color: transparent;
        }
        .table-row-cell:selected .table-cell { -fx-text-fill: white; }

        .progress-bar { -fx-background-color: transparent; }
        .progress-bar > .track {
            -fx-background-color: #0f1a2c;
            -fx-background-insets: 0;
            -fx-background-radius: 3;
        }
        .progress-bar > .bar {
            -fx-background-color: -fx-accent;
            -fx-background-insets: 0;
            -fx-background-radius: 3;
            -fx-padding: 3px;
        }

        /* ---------- Charts ---------- */
        .chart { -fx-background-color: transparent; -fx-padding: 0; }
        .chart-content { -fx-padding: 0; }
        .chart-plot-background { -fx-background-color: transparent; }

        .chart-pie-label {
            -fx-fill: #e8eef7;
            -fx-font-size: 11.5px;
            -fx-font-weight: bold;
        }
        .chart-pie-label-line { -fx-stroke: #5f7592; }
        .chart-pie {
            -fx-border-color: #152033;
            -fx-border-width: 2;
        }

        .axis { -fx-tick-label-fill: #8a9bb3; -fx-font-size: 11.5px; }
        .axis-label { -fx-text-fill: #8a9bb3; -fx-font-size: 11.5px; }
        .axis:left, .axis:bottom {
            -fx-border-color: #26364d;
        }
        .axis-tick-mark, .axis-minor-tick-mark { -fx-stroke: transparent; }

        .chart-horizontal-grid-lines { -fx-stroke: #1f2f46; }
        .chart-vertical-grid-lines { -fx-stroke: transparent; }
        .chart-horizontal-zero-line { -fx-stroke: #26364d; }
        .chart-alternative-row-fill { -fx-fill: transparent; }
        .chart-bar { -fx-background-radius: 5 5 0 0; }
        """;

    @Override
    public void start(Stage stage) {

        // ================= HEADER =================

        Label logo = new Label("N");
        logo.setMinSize(40, 40);
        logo.setMaxSize(40, 40);
        logo.setAlignment(Pos.CENTER);
        logo.setStyle(
            "-fx-background-color: linear-gradient(to bottom right, #0ea5d6, #0a6f9a);" +
            "-fx-background-radius: 10px;" +
            "-fx-text-fill: white;" +
            "-fx-font-size: 22px;" +
            "-fx-font-weight: bold;"
        );

        Label appTitle = new Label("NIDS Monitor");
        appTitle.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 18px;" +
            "-fx-font-weight: bold;"
        );

        Label subtitle = new Label("Network intrusion detection system");
        subtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 11px;"
        );

        VBox titleBox = new VBox(2, appTitle, subtitle);
        titleBox.setAlignment(Pos.CENTER_LEFT);

        HBox branding = new HBox(12, logo, titleBox);
        branding.setAlignment(Pos.CENTER_LEFT);

        Label statusDot = new Label("●");
        statusDot.setStyle(
            "-fx-text-fill: #34d399;" +
            "-fx-font-size: 9px;"
        );

        Label statusText = new Label("System ready");
        statusText.setStyle(
            "-fx-text-fill: #34d399;" +
            "-fx-font-size: 12px;" +
            "-fx-font-weight: bold;"
        );

        HBox statusBox = new HBox(8, statusDot, statusText);
        statusBox.setAlignment(Pos.CENTER);
        statusBox.setPadding(new Insets(7, 14, 7, 14));
        statusBox.setStyle(
            "-fx-background-color: #10302a;" +
            "-fx-background-radius: 20px;" +
            "-fx-border-color: #1c5b4c;" +
            "-fx-border-radius: 20px;"
        );

        HBox header = new HBox(20, branding, statusBox);
        header.setAlignment(Pos.CENTER_LEFT);
        header.setPadding(new Insets(14, 28, 14, 28));
        header.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-width: 0 0 1px 0;"
        );

        HBox.setHgrow(branding, Priority.ALWAYS);

        // ================= SIDEBAR =================

        Label navigationTitle = new Label("Workspace");
        navigationTitle.setPadding(new Insets(0, 0, 4, 12));
        navigationTitle.setStyle(
            "-fx-text-fill: #5f7592;" +
            "-fx-font-size: 11px;" +
            "-fx-font-weight: bold;"
        );

        dashboardMenu = createMenuLabel("▣   Dashboard");
        trafficMenu = createMenuLabel("◈   Traffic statistics");
        alertsMenu = createMenuLabel("⚠   Security alerts");
        aboutMenu = createMenuLabel("ⓘ   About NIDS");

        activeMenu = dashboardMenu;
        setActiveMenu(dashboardMenu);

        VBox sidebar = new VBox(
            6,
            navigationTitle,
            dashboardMenu,
            trafficMenu,
            alertsMenu,
            aboutMenu
        );

        sidebar.setPadding(new Insets(26, 14, 25, 14));
        sidebar.setPrefWidth(230);
        sidebar.setMinWidth(230);
        sidebar.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-width: 0 1px 0 0;"
        );

        // ================= PAGE HEADING =================

        Label pageTitle = new Label("Security overview");
        pageTitle.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 26px;" +
            "-fx-font-weight: bold;"
        );

        Label pageSubtitle = new Label(
            "Monitor network activity and detected security events."
        );
        pageSubtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 13px;"
        );

        VBox pageHeading = new VBox(6, pageTitle, pageSubtitle);
        pageHeading.setAlignment(Pos.CENTER_LEFT);

        // ================= REFRESH BUTTON =================

        Button refreshButton = new Button("↻   Refresh data");
        String buttonBase =
            "-fx-text-fill: white;" +
            "-fx-font-size: 12.5px;" +
            "-fx-font-weight: bold;" +
            "-fx-padding: 10px 18px;" +
            "-fx-background-radius: 8px;" +
            "-fx-cursor: hand;";

        refreshButton.setStyle("-fx-background-color: #0a86b5;" + buttonBase);
        refreshButton.setOnMouseEntered(e ->
            refreshButton.setStyle("-fx-background-color: #0fa0d6;" + buttonBase));
        refreshButton.setOnMouseExited(e ->
            refreshButton.setStyle("-fx-background-color: #0a86b5;" + buttonBase));
        refreshButton.setOnAction(e -> refreshDashboard());

        
        // ================= LIVE CAPTURE ACTIONS =================

        // START CAPTURE
        
        startCaptureButton.setOnAction(e -> {

            PcapNetworkInterface selectedDevice =
                adapterComboBox.getValue();

            if (selectedDevice == null) {

                captureStatusLabel.setText(
                    "Please select a network adapter."
                );

                return;
            }

            captureStatusLabel.setText("Starting capture...");

            startCaptureButton.setDisable(true);
            adapterComboBox.setDisable(true);
            stopCaptureButton.setDisable(false);

            liveCaptureService = new LiveCaptureService(

                selectedDevice,

                status -> Platform.runLater(() ->
                    captureStatusLabel.setText(status)
                ),

                stats -> Platform.runLater(() -> {

                    startCaptureButton.setDisable(false);
                    adapterComboBox.setDisable(false);
                    stopCaptureButton.setDisable(true);

                    refreshDashboard();

                })
            );

            liveCaptureService.startCapture();
        });


        // STOP CAPTURE
        stopCaptureButton.setOnAction(e -> {

            if (liveCaptureService != null
                    && liveCaptureService.isCapturing()) {

                captureStatusLabel.setText("Stopping capture...");

                stopCaptureButton.setDisable(true);

                liveCaptureService.stopCapture();
            }
        });


        
        Region headingSpacer = new Region();
        HBox.setHgrow(headingSpacer, Priority.ALWAYS);

        // Start capture button
        startCaptureButton.setStyle(
            "-fx-background-color: #059669;" +
            "-fx-text-fill: white;" +
            "-fx-font-size: 12px;" +
            "-fx-font-weight: bold;" +
            "-fx-padding: 10px 14px;" +
            "-fx-background-radius: 8px;" +
            "-fx-cursor: hand;"
        );

        // Stop capture button
        stopCaptureButton.setStyle(
            "-fx-background-color: #dc2626;" +
            "-fx-text-fill: white;" +
            "-fx-font-size: 12px;" +
            "-fx-font-weight: bold;" +
            "-fx-padding: 10px 14px;" +
            "-fx-background-radius: 8px;" +
            "-fx-cursor: hand;"
        );

        stopCaptureButton.setDisable(true);

        // Capture status
        captureStatusLabel.setStyle(
            "-fx-text-fill: #8a9bb3;" +
            "-fx-font-size: 11px;"
        );

        // Capture controls
        HBox captureControls = new HBox(
            10,
            adapterComboBox,
            startCaptureButton,
            stopCaptureButton
        );

        captureControls.setAlignment(Pos.CENTER);

        adapterComboBox.setPrefWidth(300);

        loadNetworkAdapters();

        // Complete heading row
        HBox headingRow = new HBox(
            12,
            pageHeading,
            headingSpacer,
            captureControls,
            refreshButton
        );

        headingRow.setAlignment(Pos.CENTER_LEFT);


        // ================= STATISTIC CARDS =================

        Label statisticsTitle = createSectionTitle("Network traffic");

        Label statisticsSubtitle = new Label(
            "Packet distribution from the latest analysis"
        );
        statisticsSubtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 12px;"
        );

        VBox statisticsHeading = new VBox(
            4, statisticsTitle, statisticsSubtitle
        );

        HBox captureStatusBox = new HBox(
            8,
            new Label("●"),
            captureStatusLabel
        );

        captureStatusBox.setAlignment(Pos.CENTER_LEFT);

        GridPane statsGrid = new GridPane();
        statsGrid.setHgap(16);
        statsGrid.setVgap(16);

        for (int i = 0; i < 3; i++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(33.33);
            column.setHgrow(Priority.ALWAYS);
            statsGrid.getColumnConstraints().add(column);
        }

        statsGrid.add(createStatCard("Total packets", totalPackets, "#38bdf8", 0), 0, 0);
        statsGrid.add(createStatCard("TCP packets", tcpPackets, "#34d399", 1), 1, 0);
        statsGrid.add(createStatCard("UDP packets", udpPackets, "#a78bfa", 2), 2, 0);
        statsGrid.add(createStatCard("ICMP packets", icmpPackets, "#fb923c", 3), 0, 1);
        statsGrid.add(createStatCard("ARP packets", arpPackets, "#2dd4bf", 4), 1, 1);
        statsGrid.add(createStatCard("Other packets", otherPackets, "#94a3b8", 5), 2, 1);

        // ================= ANALYSIS INFORMATION =================

        Label analysisIcon = new Label("◷");
        analysisIcon.setStyle(
            "-fx-text-fill: " + accent + ";" +
            "-fx-font-size: 22px;"
        );

        Label analysisCaption = new Label("Latest analysis");
        analysisCaption.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 11px;"
        );

        lastAnalysis.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 14px;" +
            "-fx-font-weight: bold;"
        );

        VBox analysisText = new VBox(3, analysisCaption, lastAnalysis);

        HBox analysisBox = new HBox(14, analysisIcon, analysisText);
        analysisBox.setAlignment(Pos.CENTER_LEFT);
        analysisBox.setPadding(new Insets(15, 20, 15, 20));
        analysisBox.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-background-radius: 10px;" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-radius: 10px;"
        );

        // ================= CHARTS =================

        protocolChart = new PieChart();
        protocolChart.setTitle(null);
        protocolChart.setLegendVisible(false);
        protocolChart.setLabelsVisible(true);
        protocolChart.setLabelLineLength(12);
        protocolChart.setAnimated(false);
        protocolChart.setMinSize(0, 0);
        protocolChart.setPrefHeight(290);

        CategoryAxis categoryAxis = new CategoryAxis();
        categoryAxis.setLabel(null);

        NumberAxis numberAxis = new NumberAxis();
        numberAxis.setLabel("Packets");
        numberAxis.setForceZeroInRange(true);
        numberAxis.setMinorTickVisible(false);

        trafficChart = new BarChart<>(categoryAxis, numberAxis);
        trafficChart.setTitle(null);
        trafficChart.setLegendVisible(false);
        trafficChart.setAnimated(false);
        trafficChart.setCategoryGap(28);
        trafficChart.setBarGap(6);
        trafficChart.setMinSize(0, 0);
        trafficChart.setPrefHeight(290);

        severityChart = new PieChart();
        severityChart.setTitle(null);
        severityChart.setLegendVisible(false);
        severityChart.setLabelsVisible(true);
        severityChart.setLabelLineLength(12);
        severityChart.setAnimated(false);
        severityChart.setMinSize(0, 0);
        severityChart.setPrefHeight(290);

        VBox protocolPanel = createChartPanel(
            "Protocol distribution",
            "Share of each protocol in the latest analysis",
            protocolChart
        );

        VBox trafficPanel = createChartPanel(
            "Traffic comparison",
            "Packet counts across protocols",
            trafficChart
        );

        VBox severityPanel = createChartPanel(
            "Alert severity",
            "Saved security alerts by severity",
            severityChart
        );

        GridPane chartRow = new GridPane();
        chartRow.setHgap(16);

        for (int i = 0; i < 3; i++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(33.33);
            column.setHgrow(Priority.ALWAYS);
            chartRow.getColumnConstraints().add(column);
        }

        chartRow.add(protocolPanel, 0, 0);
        chartRow.add(trafficPanel, 1, 0);
        chartRow.add(severityPanel, 2, 0);

        // ================= SECURITY ALERTS =================

        Label alertsTitle = createSectionTitle("Security events");

        Label alertsSubtitle = new Label(
            "Review suspicious activity detected by the system"
        );
        alertsSubtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 12px;"
        );

        VBox alertsHeading = new VBox(4, alertsTitle, alertsSubtitle);

        setupAlertTable();

        Region toolbarSpacer = new Region();
        HBox.setHgrow(toolbarSpacer, Priority.ALWAYS);

        // Severity filter dropdown
        severityFilter.getItems().addAll(
            "All severities",
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW"
        );

        // Alert search field
        alertSearch.setPromptText("Search alerts or IP...");
        alertSearch.setPrefWidth(200);

        alertSearch.setStyle(
            "-fx-background-color: #1a2840;" +
            "-fx-text-fill: #e8eef7;" +
            "-fx-prompt-text-fill: #8a9bb3;" +
            "-fx-font-size: 11.5px;" +
            "-fx-background-radius: 7px;" +
            "-fx-border-color: #26364d;" +
            "-fx-border-radius: 7px;"
        );

        // Apply filtering whenever the user types
        alertSearch.textProperty().addListener(
            (observable, oldValue, newValue) -> applyAlertFilter()
        );

        severityFilter.setValue("All severities");
        severityFilter.setPrefWidth(145);

        severityFilter.setStyle(
            "-fx-background-color: #1a2840;" +
            "-fx-text-fill: #e8eef7;" +
            "-fx-font-size: 11.5px;" +
            "-fx-background-radius: 7px;"
        );

        severityFilter.setOnAction(e -> applyAlertFilter());

        Button exportButton = new Button("Export CSV");

        exportButton.setStyle(
            "-fx-background-color: #2563eb;" +
            "-fx-text-fill: white;" +
            "-fx-font-weight: bold;" +
            "-fx-background-radius: 6px;" +
            "-fx-padding: 9px 14px;" +
            "-fx-cursor: hand;"
        );

        exportButton.setOnAction(event -> exportAlertsToCSV());

        HBox alertsToolbar = new HBox(
            12,
            alertsHeading,
            toolbarSpacer,
            alertSearch,
            severityFilter,
            alertCount,
            exportButton
        );

        alertsToolbar.setAlignment(Pos.CENTER_LEFT);

        VBox alertDetailsPanel = createAlertDetailsPanel();

        alertTable.getSelectionModel().selectedItemProperty().addListener(
            (observable, oldAlert, selectedAlert) ->
                updateAlertDetails(selectedAlert)
        );

        VBox alertsPanel = new VBox(
            16,
            alertsToolbar,
            alertTable,
            alertDetailsPanel
        );

        alertsPanel.setPadding(new Insets(20));
        alertsPanel.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-background-radius: 12px;" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-radius: 12px;"
        );

        // ================= MAIN CONTENT LAYOUT =================

        VBox content = new VBox(
            24,
            headingRow,
            captureStatusBox,
            statisticsHeading,
            statsGrid,
            analysisBox,
            chartRow,
            alertsPanel
        );

        content.setPadding(new Insets(30, 32, 32, 32));
        content.setStyle("-fx-background-color: " + background + ";");

        ScrollPane scrollPane = new ScrollPane(content);
        scrollPane.setFitToWidth(true);
        scrollPane.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scrollPane.setStyle(
            "-fx-background: " + background + ";" +
            "-fx-background-color: " + background + ";"
        );

        // ================= NAVIGATION ACTIONS =================

        dashboardMenu.setOnMouseClicked(e -> {
            setActiveMenu(dashboardMenu);
            scrollPane.setVvalue(0);
        });

        trafficMenu.setOnMouseClicked(e -> {
            setActiveMenu(trafficMenu);
            scrollToSection(scrollPane, content, chartRow);
        });

        alertsMenu.setOnMouseClicked(e -> {
            setActiveMenu(alertsMenu);
            scrollToSection(scrollPane, content, alertsPanel);
        });

        aboutMenu.setOnMouseClicked(e -> {
            setActiveMenu(aboutMenu);

            javafx.scene.control.Alert about =
                new javafx.scene.control.Alert(
                    javafx.scene.control.Alert.AlertType.INFORMATION
                );

            about.setTitle("About NIDS");
            about.setHeaderText(
                "Network Intrusion Detection System"
            );

            about.setContentText(
                "A Java-based network monitoring application.\n\n" +
                "Technologies:\n" +
                "• Java 21\n" +
                "• Pcap4J\n" +
                "• SQLite Database\n" +
                "• JavaFX\n\n" +
                "The application analyzes network packets and " +
                "detects suspicious traffic patterns."
            );

            about.showAndWait();
        });

        // ================= ROOT LAYOUT =================

        BorderPane root = new BorderPane();
        root.setTop(header);
        root.setLeft(sidebar);
        root.setCenter(scrollPane);
        root.setStyle(
            "-fx-background-color: " + background + ";" + fontFamily
        );

        refreshDashboard();

        Scene scene = new Scene(root, 1250, 850);
        scene.getStylesheets().add(
            "data:text/css;base64," +
            Base64.getEncoder().encodeToString(
                CSS.getBytes(StandardCharsets.UTF_8)
            )
        );

        stage.setTitle("NIDS Monitor | Network Security Dashboard");
        stage.setMinWidth(950);
        stage.setMinHeight(650);
        stage.setScene(scene);
        stage.show();
    }

    // ================= MENU LABELS =================

    private Label createMenuLabel(String text) {

        Label label = new Label(text);
        label.setMaxWidth(Double.MAX_VALUE);
        label.setPadding(new Insets(12, 14, 12, 14));

        updateMenuStyle(label, false);

        label.setOnMouseEntered(e -> {
            if (label != activeMenu) {
                label.setStyle(
                    "-fx-background-color: #1d2d45;" +
                    "-fx-text-fill: #e8eef7;" +
                    "-fx-font-size: 13px;" +
                    "-fx-background-radius: 8px;" +
                    "-fx-cursor: hand;"
                );
            }
        });

        label.setOnMouseExited(e ->
            updateMenuStyle(label, label == activeMenu)
        );

        return label;
    }

    private void updateMenuStyle(Label label, boolean selected) {

        String bg = selected ? "#10374f" : "transparent";
        String color = selected ? "#38bdf8" : "#a9b8cb";
        String edge = selected ? "#38bdf8" : "transparent";

        label.setStyle(
            "-fx-background-color: " + bg + ";" +
            "-fx-text-fill: " + color + ";" +
            "-fx-font-size: 13px;" +
            "-fx-font-weight: " + (selected ? "bold" : "normal") + ";" +
            "-fx-background-radius: 8px;" +
            "-fx-border-color: transparent transparent transparent " + edge + ";" +
            "-fx-border-width: 0 0 0 3px;" +
            "-fx-border-radius: 8px;" +
            "-fx-cursor: hand;"
        );
    }

    private void setActiveMenu(Label selected) {

        activeMenu = selected;

        updateMenuStyle(dashboardMenu, selected == dashboardMenu);
        updateMenuStyle(trafficMenu, selected == trafficMenu);
        updateMenuStyle(alertsMenu, selected == alertsMenu);
        updateMenuStyle(aboutMenu, selected == aboutMenu);
    }

    // ================= SECTION TITLE =================

    private Label createSectionTitle(String title) {

        Label label = new Label(title);

        label.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 16px;" +
            "-fx-font-weight: bold;"
        );

        return label;
    }

    // ================= STATISTIC CARDS =================

    private VBox createStatCard(
            String title,
            Label value,
            String color,
            int index) {

        Label dot = new Label("●");
        dot.setStyle(
            "-fx-text-fill: " + color + ";" +
            "-fx-font-size: 9px;"
        );

        Label heading = new Label(title);
        heading.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 12px;" +
            "-fx-font-weight: bold;"
        );

        HBox headingRow = new HBox(8, dot, heading);
        headingRow.setAlignment(Pos.CENTER_LEFT);

        value.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 32px;" +
            "-fx-font-weight: bold;"
        );

        Label share = new Label("—");
        share.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 11.5px;"
        );
        shareLabels[index] = share;

        ProgressBar bar = new ProgressBar(0);
        bar.setMaxWidth(Double.MAX_VALUE);
        bar.setPrefHeight(6);
        bar.setMinHeight(6);
        bar.setMaxHeight(6);
        bar.setStyle("-fx-accent: " + color + ";");
        shareBars[index] = bar;

        VBox card = new VBox(8, headingRow, value, share, bar);
        card.setAlignment(Pos.CENTER_LEFT);
        card.setPadding(new Insets(18, 20, 18, 20));
        card.setMaxWidth(Double.MAX_VALUE);

        String base =
            "-fx-background-radius: 12px;" +
            "-fx-border-radius: 12px;" +
            "-fx-border-width: 1px;";

        card.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-border-color: " + border + ";" +
            base
        );

        card.setOnMouseEntered(e ->
            card.setStyle(
                "-fx-background-color: " + panelRaised + ";" +
                "-fx-border-color: " + color + ";" +
                base
            )
        );

        card.setOnMouseExited(e ->
            card.setStyle(
                "-fx-background-color: " + panel + ";" +
                "-fx-border-color: " + border + ";" +
                base
            )
        );

        return card;
    }

    // ================= CHART PANEL =================

    private VBox createChartPanel(
            String heading,
            String description,
            javafx.scene.Node chart) {

        Label title = createSectionTitle(heading);

        Label subtitle = new Label(description);
        subtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 12px;"
        );

        VBox titleBox = new VBox(4, title, subtitle);

        VBox box = new VBox(10, titleBox, chart);
        box.setPadding(new Insets(20));
        box.setMaxWidth(Double.MAX_VALUE);
        box.setMinWidth(0);
        VBox.setVgrow(chart, Priority.ALWAYS);
        box.setStyle(
            "-fx-background-color: " + panel + ";" +
            "-fx-background-radius: 12px;" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-radius: 12px;"
        );

        return box;
    }

    // ================= ALERT DETAILS PANEL =================

    private VBox createAlertDetailsPanel() {

        Label heading = createSectionTitle("Alert details");

        Label subtitle = new Label(
            "Select an event above to inspect its information."
        );
        subtitle.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 12px;"
        );

        VBox headingBox = new VBox(4, heading, subtitle);

        // First row
        VBox typeBox = createDetailItem("ALERT TYPE", detailType);
        VBox severityBox = createDetailItem("SEVERITY", detailSeverity);

        HBox firstRow = new HBox(30, typeBox, severityBox);
        HBox.setHgrow(typeBox, Priority.ALWAYS);
        HBox.setHgrow(severityBox, Priority.ALWAYS);

        // Second row
        VBox sourceBox = createDetailItem("SOURCE IP", detailSource);
        VBox destinationBox =
            createDetailItem("DESTINATION IP", detailDestination);

        HBox secondRow = new HBox(30, sourceBox, destinationBox);
        HBox.setHgrow(sourceBox, Priority.ALWAYS);
        HBox.setHgrow(destinationBox, Priority.ALWAYS);

        // Description
        VBox messageBox =
            createDetailItem("DESCRIPTION", detailMessage);

        detailMessage.setWrapText(true);
        detailMessage.setMaxWidth(Double.MAX_VALUE);

        // Timestamp
        VBox timestampBox =
            createDetailItem("TIMESTAMP", detailTimestamp);

        VBox details = new VBox(
            18,
            headingBox,
            firstRow,
            secondRow,
            messageBox,
            timestampBox
        );

        details.setPadding(new Insets(18));
        details.setStyle(
            "-fx-background-color: #101b2d;" +
            "-fx-background-radius: 10px;" +
            "-fx-border-color: " + border + ";" +
            "-fx-border-radius: 10px;"
        );

        return details;
    }

    private VBox createDetailItem(String heading, Label value) {

        Label title = new Label(heading);
        title.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 10px;" +
            "-fx-font-weight: bold;"
        );

        value.setStyle(
            "-fx-text-fill: " + textColor + ";" +
            "-fx-font-size: 13px;" +
            "-fx-font-weight: bold;"
        );

        VBox box = new VBox(7, title, value);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setMaxWidth(Double.MAX_VALUE);

        return box;
    }

    // ================= UPDATE ALERT DETAILS =================

    private void updateAlertDetails(Alert alert) {

        if (alert == null) {

            detailType.setText("Select an alert");
            detailSeverity.setText("—");
            detailSource.setText("—");
            detailDestination.setText("—");

            detailMessage.setText(
                "Select an alert from the table to view its details."
            );

            detailTimestamp.setText("—");

            return;
        }

        detailType.setText(alert.getType());

        String severity = alert.getSeverity().toString();
        detailSeverity.setText(severity);

        // Color the severity according to its level
        switch (severity) {
            case "CRITICAL":
            case "HIGH":
                detailSeverity.setStyle(
                    "-fx-text-fill: #fb7185;" +
                    "-fx-font-size: 13px;" +
                    "-fx-font-weight: bold;"
                );
                break;

            case "MEDIUM":
                detailSeverity.setStyle(
                    "-fx-text-fill: #fbbf24;" +
                    "-fx-font-size: 13px;" +
                    "-fx-font-weight: bold;"
                );
                break;

            case "LOW":
                detailSeverity.setStyle(
                    "-fx-text-fill: #34d399;" +
                    "-fx-font-size: 13px;" +
                    "-fx-font-weight: bold;"
                );
                break;

            default:
                detailSeverity.setStyle(
                    "-fx-text-fill: " + textColor + ";" +
                    "-fx-font-size: 13px;" +
                    "-fx-font-weight: bold;"
                );
        }

        detailSource.setText(alert.getSourceIP());
        detailDestination.setText(alert.getDestinationIP());
        detailMessage.setText(alert.getMessage());

        detailTimestamp.setText(
            formatTimestamp(alert.getTimestamp())
        );
    }

    // ================= ALERT TABLE =================

    private void setupAlertTable() {

        TableColumn<Alert, String> typeColumn =
            new TableColumn<>("ALERT TYPE");

        typeColumn.setCellValueFactory(
            new PropertyValueFactory<>("type")
        );

        TableColumn<Alert, String> severityColumn =
            new TableColumn<>("SEVERITY");

        severityColumn.setCellValueFactory(
            data -> new ReadOnlyStringWrapper(
                data.getValue().getSeverity().toString()
            )
        );

        severityColumn.setCellFactory(column ->
            new TableCell<Alert, String>() {

                @Override
                protected void updateItem(String severity, boolean empty) {
                    super.updateItem(severity, empty);

                    if (empty || severity == null) {
                        setGraphic(null);
                        setText(null);
                        return;
                    }

                    Label badge = new Label(severity);

                    String badgeBackground;
                    String badgeText;

                    switch (severity) {
                        case "CRITICAL":
                            badgeBackground = "#7f1d1d";
                            badgeText = "#fecaca";
                            break;
                        case "HIGH":
                            badgeBackground = "#4a1d24";
                            badgeText = "#fb7185";
                            break;
                        case "MEDIUM":
                            badgeBackground = "#43300f";
                            badgeText = "#fbbf24";
                            break;
                        case "LOW":
                            badgeBackground = "#0f3b2c";
                            badgeText = "#34d399";
                            break;
                        default:
                            badgeBackground = "#26364d";
                            badgeText = "#94a3b8";
                    }

                    badge.setStyle(
                        "-fx-background-color: " + badgeBackground + ";" +
                        "-fx-text-fill: " + badgeText + ";" +
                        "-fx-font-size: 10.5px;" +
                        "-fx-font-weight: bold;" +
                        "-fx-padding: 4px 10px;" +
                        "-fx-background-radius: 20px;"
                    );

                    setAlignment(Pos.CENTER_LEFT);
                    setGraphic(badge);
                    setText(null);
                }
            }
        );

        TableColumn<Alert, String> sourceColumn =
            new TableColumn<>("SOURCE IP");

        sourceColumn.setCellValueFactory(
            new PropertyValueFactory<>("sourceIP")
        );

        TableColumn<Alert, String> destinationColumn =
            new TableColumn<>("DESTINATION IP");

        destinationColumn.setCellValueFactory(
            new PropertyValueFactory<>("destinationIP")
        );

        TableColumn<Alert, String> messageColumn =
            new TableColumn<>("DESCRIPTION");

        messageColumn.setCellValueFactory(
            new PropertyValueFactory<>("message")
        );

        TableColumn<Alert, String> timeColumn =
            new TableColumn<>("TIMESTAMP");

        timeColumn.setCellValueFactory(
            data -> new ReadOnlyStringWrapper(
                formatTimestamp(data.getValue().getTimestamp())
            )
        );

        // Relative widths (used by the constrained resize policy)
        typeColumn.setPrefWidth(170);
        severityColumn.setPrefWidth(100);
        sourceColumn.setPrefWidth(130);
        destinationColumn.setPrefWidth(140);
        messageColumn.setPrefWidth(380);
        timeColumn.setPrefWidth(190);

        // Show the full description when the text is cut off
        messageColumn.setCellFactory(column ->
            new TableCell<Alert, String>() {
                @Override
                protected void updateItem(String text, boolean empty) {
                    super.updateItem(text, empty);
                    if (empty || text == null) {
                        setText(null);
                        setTooltip(null);
                    } else {
                        setText(text);
                        setTooltip(new javafx.scene.control.Tooltip(text));
                    }
                }
            }
        );

        alertTable.getColumns().addAll(
            typeColumn,
            severityColumn,
            sourceColumn,
            destinationColumn,
            messageColumn,
            timeColumn
        );

        alertTable.setColumnResizePolicy(
            TableView.CONSTRAINED_RESIZE_POLICY
        );

        Label placeholder = new Label("No security events found.");
        placeholder.setStyle(
            "-fx-text-fill: " + muted + ";" +
            "-fx-font-size: 13px;"
        );
        alertTable.setPlaceholder(placeholder);

        alertTable.setMinHeight(260);
        alertTable.setPrefHeight(390);
        alertTable.setFixedCellSize(46);
    }

    // ================= REFRESH DASHBOARD =================

    private void refreshDashboard() {

        System.out.println("Refreshing Dashboard...");

        loadStatistics();
        loadAlerts();

        System.out.println("Dashboard refresh completed");
    }

    // ================= LOAD STATISTICS =================

    private void loadStatistics() {

        int[] stats = DatabaseManager.getLatestPacketStatistics();

        String timestamp =
            DatabaseManager.getLatestPacketStatisticsTime();

        lastAnalysis.setText(formatTimestamp(timestamp));

        if (stats == null) {
            totalPackets.setText("0");
            tcpPackets.setText("0");
            udpPackets.setText("0");
            icmpPackets.setText("0");
            arpPackets.setText("0");
            otherPackets.setText("0");

            for (int i = 0; i < 6; i++) {
                shareLabels[i].setText("—");
                shareBars[i].setProgress(0);
            }

            updateProtocolCharts(new int[6]);
            return;
        }

        totalPackets.setText(String.valueOf(stats[0]));
        tcpPackets.setText(String.valueOf(stats[1]));
        udpPackets.setText(String.valueOf(stats[2]));
        icmpPackets.setText(String.valueOf(stats[3]));
        arpPackets.setText(String.valueOf(stats[4]));
        otherPackets.setText(String.valueOf(stats[5]));

        shareLabels[0].setText("All captured packets");
        shareBars[0].setProgress(stats[0] > 0 ? 1 : 0);

        for (int i = 1; i < 6; i++) {
            double ratio = stats[0] > 0
                ? Math.min(1.0, stats[i] / (double) stats[0])
                : 0;
            shareLabels[i].setText(
                String.format("%.0f%% of total traffic", ratio * 100)
            );
            shareBars[i].setProgress(ratio);
        }

        updateProtocolCharts(stats);
    }

    // ================= UPDATE PROTOCOL CHARTS =================

    private void updateProtocolCharts(int[] stats) {

        int[] values = {
            stats[1], stats[2], stats[3], stats[4], stats[5]
        };

        protocolChart.getData().clear();

        for (int i = 0; i < PROTOCOL_NAMES.length; i++) {
            if (values[i] > 0) {
                addPieSlice(
                    protocolChart,
                    PROTOCOL_NAMES[i],
                    values[i],
                    PROTOCOL_COLORS[i]
                );
            }
        }

        trafficChart.getData().clear();

        XYChart.Series<String, Number> series =
            new XYChart.Series<>();

        series.setName("Packets");

        for (int i = 0; i < PROTOCOL_NAMES.length; i++) {

            XYChart.Data<String, Number> point =
                new XYChart.Data<>(PROTOCOL_NAMES[i], values[i]);

            final String color = PROTOCOL_COLORS[i];

            point.nodeProperty().addListener((obs, oldNode, newNode) -> {
                if (newNode != null) {
                    newNode.setStyle("-fx-bar-fill: " + color + ";");
                }
            });

            series.getData().add(point);
        }

        trafficChart.getData().add(series);
    }

    // ================= COLORED PIE SLICES =================

    private void addPieSlice(
            PieChart chart,
            String name,
            int value,
            String color) {

        PieChart.Data slice =
            new PieChart.Data(name + "  " + value, value);

        slice.nodeProperty().addListener((obs, oldNode, newNode) -> {
            if (newNode != null) {
                newNode.setStyle("-fx-pie-color: " + color + ";");
            }
        });

        chart.getData().add(slice);

        if (slice.getNode() != null) {
            slice.getNode().setStyle("-fx-pie-color: " + color + ";");
        }
    }

    // ================= LOAD ALERTS =================

    private void loadAlerts() {

        List<Alert> alerts = DatabaseManager.getSavedAlerts();

        // Keep a complete copy of all saved alerts
        allAlerts.setAll(alerts);

        // Update the severity chart using ALL alerts
        updateSeverityChart(alerts);

        // Apply the currently selected table filter
        applyAlertFilter();
    }


    // ================= APPLY ALERT FILTER =================

    private void applyAlertFilter() {

        String selectedSeverity = severityFilter.getValue();

        String searchText = alertSearch.getText();

        if (searchText == null) {
            searchText = "";
        }

        searchText = searchText.trim().toLowerCase();

        ObservableList<Alert> filteredAlerts =
            FXCollections.observableArrayList();

        for (Alert alert : allAlerts) {

            String severity = alert.getSeverity().toString();

            // Check severity filter
            boolean matchesSeverity =
                selectedSeverity == null ||
                selectedSeverity.equals("All severities") ||
                severity.equals(selectedSeverity);

            // Check search text against alert details
            boolean matchesSearch =
                searchText.isEmpty() ||
                containsText(alert.getType(), searchText) ||
                containsText(alert.getSourceIP(), searchText) ||
                containsText(alert.getDestinationIP(), searchText) ||
                containsText(alert.getMessage(), searchText);

            // Display only alerts matching BOTH conditions
            if (matchesSeverity && matchesSearch) {
                filteredAlerts.add(alert);
            }
        }

        alertTable.setItems(filteredAlerts);

        // Adjust table height
        double rows = Math.max(
            5,
            Math.min(filteredAlerts.size(), 11)
        );

        alertTable.setPrefHeight(rows * 46 + 42);

        // Update event count
        alertCount.setText(
            "Showing " + filteredAlerts.size() +
            " of " + allAlerts.size()
        );

        String color = allAlerts.isEmpty() ? accent : "#fb7185";
        String bg = allAlerts.isEmpty() ? "#12344a" : "#3b1c26";

        alertCount.setStyle(
            "-fx-text-fill: " + color + ";" +
            "-fx-font-size: 11.5px;" +
            "-fx-font-weight: bold;" +
            "-fx-background-color: " + bg + ";" +
            "-fx-background-radius: 15px;" +
            "-fx-padding: 6px 13px;"
        );
    }

    // ================= SEARCH TEXT MATCHING =================

    private boolean containsText(String value, String searchText) {

        return value != null &&
            value.toLowerCase().contains(searchText);
    }

    // ================= UPDATE SEVERITY CHART =================

    private void updateSeverityChart(List<Alert> alerts) {

        int critical = 0;
        int high = 0;
        int medium = 0;
        int low = 0;

        for (Alert alert : alerts) {

            String severity =
                alert.getSeverity().toString();

            switch (severity) {
                case "CRITICAL":
                    critical++;
                    break;
                case "HIGH":
                    high++;
                    break;
                case "MEDIUM":
                    medium++;
                    break;
                case "LOW":
                    low++;
                    break;
                default:
                    break;
            }
        }

        severityChart.getData().clear();

        addSeveritySlice("CRITICAL", critical, "#dc2626");
        addSeveritySlice("HIGH", high, "#fb7185");
        addSeveritySlice("MEDIUM", medium, "#fbbf24");
        addSeveritySlice("LOW", low, "#34d399");
    }

    private void addSeveritySlice(String name, int value, String color) {

        if (value > 0) {
            addPieSlice(severityChart, name, value, color);
        }
    }

    // ================= TIMESTAMP FORMATTING =================

    private String formatTimestamp(String timestamp) {

        if (timestamp == null || timestamp.isEmpty()) {
            return "Not available";
        }

        try {
            LocalDateTime dateTime =
                LocalDateTime.parse(timestamp);

            return dateTime.format(formatter);

        } catch (Exception e) {
            return timestamp;
        }
    }

    private String formatTimestamp(LocalDateTime timestamp) {

        if (timestamp == null) {
            return "Not available";
        }

        return timestamp.format(formatter);
    }

    // ================= NAVIGATION SCROLLING =================

    private void scrollToSection(
            ScrollPane scrollPane,
            VBox content,
            javafx.scene.Node target) {

        content.applyCss();
        content.layout();

        double contentHeight = content.getHeight();
        double viewportHeight =
            scrollPane.getViewportBounds().getHeight();

        double maxScroll = contentHeight - viewportHeight;

        if (maxScroll <= 0) {
            scrollPane.setVvalue(0);
            return;
        }

        double targetPosition =
            target.getBoundsInParent().getMinY();

        double scrollPosition = targetPosition / maxScroll;

        scrollPane.setVvalue(
            Math.max(0, Math.min(1, scrollPosition))
        );
    }

    public static void main(String[] args) {
        launch(args);
    }
    // ================= EXPORT ALERTS TO CSV =================

    private void exportAlertsToCSV() {

        FileChooser fileChooser = new FileChooser();

        fileChooser.setTitle("Export Security Alerts");

        fileChooser.setInitialFileName("nids_alerts.csv");

        fileChooser.getExtensionFilters().add(
            new FileChooser.ExtensionFilter(
                "CSV Files",
                "*.csv"
            )
        );

        File file = fileChooser.showSaveDialog(alertTable.getScene().getWindow());

        if (file == null) {
            return;
        }

        try (PrintWriter writer = new PrintWriter(new FileWriter(file))) {

            writer.println(
                "Alert Type,Severity,Source IP,Destination IP,Description,Timestamp"
            );

            for (Alert alert : alertTable.getItems()) {

                writer.println(
                    csvEscape(alert.getType()) + "," +
                    csvEscape(alert.getSeverity().toString()) + "," +
                    csvEscape(alert.getSourceIP()) + "," +
                    csvEscape(alert.getDestinationIP()) + "," +
                    csvEscape(alert.getMessage()) + "," +
                    csvEscape(formatTimestamp(alert.getTimestamp()))
                );
            }

            System.out.println("Alerts exported successfully: " + file.getAbsolutePath());

        } catch (IOException e) {

            e.printStackTrace();
        }
    }


    // ================= CSV ESCAPE =================

    private String csvEscape(String value) {

        if (value == null) {
            return "";
        }

        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
    private void loadNetworkAdapters() {

        adapterComboBox.getItems().clear();

        try {

            List<PcapNetworkInterface> devices =
                Pcaps.findAllDevs();

            for (PcapNetworkInterface device : devices) {

                if (device.isLoopBack()) {
                    continue;
                }

                adapterComboBox.getItems().add(device);
            }

            adapterComboBox.setCellFactory(listView ->
                new javafx.scene.control.ListCell<>() {

                    @Override
                    protected void updateItem(
                            PcapNetworkInterface device,
                            boolean empty) {

                        super.updateItem(device, empty);

                        if (empty || device == null) {
                            setText(null);
                        } else {
                            setText(device.getDescription() != null
                                ? device.getDescription()
                                : device.getName());
                        }
                    }
                }
            );

            adapterComboBox.setButtonCell(
                new javafx.scene.control.ListCell<>() {

                    @Override
                    protected void updateItem(
                            PcapNetworkInterface device,
                            boolean empty) {

                        super.updateItem(device, empty);

                        if (empty || device == null) {
                            setText("Select Network Adapter");
                        } else {
                            setText(device.getDescription() != null
                                ? device.getDescription()
                                : device.getName());
                        }
                    }
                }
            );

            if (!devices.isEmpty()) {
                adapterComboBox.getItems().stream()
                    .filter(d -> !d.getAddresses().isEmpty())
                    .findFirst()
                    .ifPresent(adapterComboBox::setValue);
            }

        } catch (Exception e) {

            captureStatusLabel.setText(
                "Unable to load network adapters"
            );

            e.printStackTrace();
        }
    }
}
