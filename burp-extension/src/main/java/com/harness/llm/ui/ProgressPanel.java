package com.harness.llm.ui;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.function.Consumer;

/**
 * Panel that displays real-time progress of ongoing analyses.
 * Shows active analyses with progress bars and status.
 */
public class ProgressPanel extends JPanel {
    
    private final AnalysisTracker tracker;
    private final DefaultListModel<AnalysisStatus> listModel;
    private final JList<AnalysisStatus> progressList;
    private final JLabel statusLabel;
    private final JButton cancelSelected = new JButton("Cancel selected");
    private final JButton cancelAll = new JButton("Cancel all");
    private Consumer<String> cancelHandler = requestId -> {};
    
    public ProgressPanel(AnalysisTracker tracker) {
        this.tracker = tracker;
        this.listModel = new DefaultListModel<>();
        this.progressList = new JList<>(listModel);
        this.statusLabel = new JLabel("No active analyses", SwingConstants.CENTER);
        
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("Active Analysis"));
        setPreferredSize(new Dimension(400, 200));
        
        // Setup list
        progressList.setCellRenderer(new ProgressCellRenderer());
        progressList.setVisibleRowCount(5);
        JScrollPane scrollPane = new JScrollPane(progressList);
        add(scrollPane, BorderLayout.CENTER);
        
        // Setup status label
        statusLabel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        cancelSelected.addActionListener(e -> cancel(progressList.getSelectedValuesList()));
        cancelAll.addActionListener(e -> cancel(tracker.getActiveAnalyses()));
        progressList.addListSelectionListener(e -> updateButtons());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        buttons.add(cancelSelected);
        buttons.add(cancelAll);
        JPanel bottom = new JPanel(new BorderLayout());
        bottom.add(statusLabel, BorderLayout.CENTER);
        bottom.add(buttons, BorderLayout.EAST);
        add(bottom, BorderLayout.SOUTH);
        updateButtons();
        
        // Register listeners
        tracker.addStatusListener(this::updateStatus);
        tracker.addBulkListener(this::updateAll);
        
        // Initial update
        updateAll(tracker.getAllAnalyses());
    }
    
    /** Called with the tracker id of each analysis the operator cancels. */
    public void setCancelHandler(Consumer<String> handler) {
        this.cancelHandler = handler == null ? requestId -> {} : handler;
    }

    private void cancel(List<AnalysisStatus> analyses) {
        for (AnalysisStatus status : analyses) cancelHandler.accept(status.getRequestId());
    }

    private void updateButtons() {
        cancelSelected.setEnabled(!progressList.isSelectionEmpty());
        cancelAll.setEnabled(!listModel.isEmpty());
    }

    private void updateStatus(AnalysisStatus status) {
        SwingUtilities.invokeLater(() -> {
            updateList();
            updateStatusLabel();
        });
    }
    
    private void updateAll(List<AnalysisStatus> analyses) {
        SwingUtilities.invokeLater(() -> {
            updateList();
            updateStatusLabel();
        });
    }
    
    private void updateList() {
        // Refilling the list drops its selection, and every status change refills it.
        List<AnalysisStatus> selected = progressList.getSelectedValuesList();
        listModel.clear();
        for (AnalysisStatus status : tracker.getActiveAnalyses()) {
            listModel.addElement(status);
        }
        for (int i = 0; i < listModel.size(); i++) {
            if (selected.contains(listModel.get(i))) progressList.addSelectionInterval(i, i);
        }
        updateButtons();
        
        if (listModel.isEmpty()) {
            statusLabel.setText("No active analyses");
        }
    }
    
    private void updateStatusLabel() {
        int activeCount = tracker.getActiveCount();
        int completedCount = tracker.getCompletedCount();
        long notReviewed = tracker.getCompletedAnalyses().stream()
                .filter(a -> a.getStatus() == AnalysisStatus.Status.NOT_REVIEWED
                        || a.getStatus() == AnalysisStatus.Status.DEGRADED
                        || a.getStatus() == AnalysisStatus.Status.ERROR).count();
        String gaps = notReviewed == 0 ? "" : ", " + notReviewed + " failed or not fully reviewed";
        
        if (activeCount > 0) {
            statusLabel.setText(String.format("%d analysis(es) in progress, %d ended%s",
                    activeCount, completedCount, gaps));
        } else if (completedCount > 0) {
            statusLabel.setText(String.format("%s (%d total%s)",
                    notReviewed == 0 ? "All analyses complete" : "All analyses ended", completedCount, gaps));
        } else {
            statusLabel.setText("No analyses yet");
        }
    }
    
    /**
     * Custom cell renderer for progress items.
     */
    private static class ProgressCellRenderer extends DefaultListCellRenderer {
        @Override
        public Component getListCellRendererComponent(JList<?> list, Object value, 
                                                        int index, boolean isSelected, boolean cellHasFocus) {
            if (value instanceof AnalysisStatus status) {
                return new ProgressCell(status, isSelected, cellHasFocus, list.getBackground());
            }
            return super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
        }
    }
    
    /**
     * Custom cell component for displaying analysis progress.
     */
    private static class ProgressCell extends JPanel {
        public ProgressCell(AnalysisStatus status, boolean isSelected, boolean hasFocus, Color listBackground) {
            setLayout(new BorderLayout(5, 5));
            setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));
            
            if (isSelected) {
                setBackground(new Color(200, 220, 255));
            } else {
                setBackground(listBackground);
            }
            
            // Left side: status icon and label
            JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
            leftPanel.setOpaque(false);
            
            // Status icon
            JLabel iconLabel = new JLabel(getStatusIcon(status.getStatus()));
            leftPanel.add(iconLabel);
            
            // Request label
            JLabel label = new JLabel(status.getRequestLabel());
            leftPanel.add(label);
            
            add(leftPanel, BorderLayout.WEST);
            
            // Center: progress bar
            JProgressBar progressBar = new JProgressBar(0, 100);
            progressBar.setValue(status.getProgress());
            progressBar.setStringPainted(true);
            progressBar.setString(String.format("%d%%", status.getProgress()));
            
            // Color based on status
            if (status.getStatus() == AnalysisStatus.Status.ERROR
                    || status.getStatus() == AnalysisStatus.Status.NOT_REVIEWED) {
                progressBar.setForeground(Color.RED);
            } else if (status.getStatus() == AnalysisStatus.Status.CANCELLED
                    || status.getStatus() == AnalysisStatus.Status.CANCELLING) {
                progressBar.setForeground(Color.GRAY);
            } else if (status.getStatus() == AnalysisStatus.Status.DEGRADED) {
                progressBar.setForeground(Color.ORANGE);
            } else {
                progressBar.setForeground(new Color(0, 128, 0));
            }
            
            add(progressBar, BorderLayout.CENTER);
            
            // Right side: details
            JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
            rightPanel.setOpaque(false);
            
            // Elapsed time
            JLabel timeLabel = new JLabel(status.getElapsedTimeString());
            rightPanel.add(timeLabel);
            
            // Current agent
            if (status.getCurrentAgent() != null && !status.getCurrentAgent().isEmpty()) {
                JLabel agentLabel = new JLabel("Agent: " + status.getCurrentAgent());
                agentLabel.setFont(new Font(agentLabel.getFont().getName(), Font.ITALIC, 
                        agentLabel.getFont().getSize() - 1));
                rightPanel.add(agentLabel);
            }
            
            // Findings count
            if (status.getFindingsCount() > 0) {
                JLabel findingsLabel = new JLabel(String.format("%d findings", status.getFindingsCount()));
                findingsLabel.setForeground(new Color(0, 100, 0));
                rightPanel.add(findingsLabel);
            }
            
            // Estimated time remaining
            String eta = status.getEstimatedTimeRemaining();
            if (!eta.isEmpty()) {
                JLabel etaLabel = new JLabel("ETA: " + eta);
                etaLabel.setFont(new Font(etaLabel.getFont().getName(), Font.ITALIC, 
                        etaLabel.getFont().getSize() - 1));
                rightPanel.add(etaLabel);
            }
            
            add(rightPanel, BorderLayout.EAST);
        }
        
        private String getStatusIcon(AnalysisStatus.Status status) {
            return switch (status) {
                case QUEUED -> "⏳";
                case ANALYZING -> "🔄";
                case COMPLETED -> "✅";
                case DEGRADED, NOT_REVIEWED -> "⚠️";
                case ERROR -> "❌";
                case CANCELLING, CANCELLED -> "⏹️";
            };
        }
    }
}
