package com.harness.llm.ui;

import com.google.gson.JsonParser;
import com.harness.llm.UnsafeModeStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The "Unsafe mode" checkbox: off on start, disabled with the server's reason
 * unless the switch is on and the acknowledgement valid, a confirm naming the
 * target and end date before it turns on, the red label while on.
 */
public final class UnsafeModeControlTest {

    private static UnsafeModeStatus status(String details) {
        return UnsafeModeStatus.fromDetails(JsonParser.parseString(details).getAsJsonObject());
    }

    private static final UnsafeModeStatus OFF = status("{\"unsafe_mode\": {\"enabled\": false}}");
    private static final UnsafeModeStatus EXPIRED = status("{\"unsafe_mode\": {\"enabled\": true,"
            + " \"acknowledgement_valid\": false, \"problems\": [\"engagement_terms.end has passed\"],"
            + " \"acknowledgement\": {\"target\": \"http://shop.test\", \"end\": \"2026-01-01T00:00:00+00:00\"}}}");
    private static final UnsafeModeStatus ON = status("{\"unsafe_mode\": {\"enabled\": true,"
            + " \"acknowledgement_valid\": true, \"problems\": [], \"acknowledgement\": {\"target\": \"http://shop.test\","
            + " \"operator\": \"op\", \"start\": \"2026-12-01T00:00:00+00:00\", \"end\": \"2026-12-31T00:00:00+00:00\"}}}");

    @Test
    @DisplayName("off on start; disabled with the reason when the switch is off or the acknowledgement invalid")
    void disabledWhenUnavailable() {
        UnsafeModeControl control = new UnsafeModeControl();
        assertFalse(control.isOn());
        assertFalse(control.isToggleEnabled());
        assertFalse(control.isArmedLabelShown());
        control.update(OFF);
        assertFalse(control.isToggleEnabled());
        assertEquals("Unavailable: " + UnsafeModeStatus.OFF_REASON, control.reasonText());
        control.update(EXPIRED);
        assertFalse(control.isToggleEnabled());
        assertTrue(control.reasonText().contains("engagement_terms.end has passed"), control.reasonText());
        control.update(ON);
        assertTrue(control.isToggleEnabled());
        assertFalse(control.isOn(), "available is not on");
    }

    @Test
    @DisplayName("turning it on asks once, naming the target and end date; declining leaves it off")
    void confirmGatesTurningOn() {
        UnsafeModeControl control = new UnsafeModeControl();
        List<Boolean> choices = new ArrayList<>();
        List<String> asked = new ArrayList<>();
        control.setSetter(choices::add);
        control.update(ON);
        control.setConfirmer(message -> { asked.add(message); return false; });
        control.checkbox().doClick();
        assertFalse(control.isOn());
        assertFalse(control.isArmedLabelShown());
        assertFalse(choices.contains(true));
        assertEquals(1, asked.size());
        assertTrue(asked.get(0).contains("http://shop.test"), asked.get(0));
        assertTrue(asked.get(0).contains("End: 2026-12-31T00:00:00+00:00"), asked.get(0));

        control.setConfirmer(message -> true);
        control.checkbox().doClick();
        assertTrue(control.isOn());
        assertTrue(control.isArmedLabelShown());
        assertEquals(List.of(true), choices);

        control.checkbox().doClick();
        assertFalse(control.isOn());
        assertFalse(control.isArmedLabelShown());
        assertEquals(List.of(true, false), choices);
    }

    @Test
    @DisplayName("a reconnect that reports the switch off unticks it and hides the label")
    void reconnectOffTurnsItOff() {
        UnsafeModeControl control = new UnsafeModeControl();
        List<Boolean> choices = new ArrayList<>();
        control.setSetter(choices::add);
        control.setConfirmer(message -> true);
        control.update(ON);
        control.checkbox().doClick();
        assertTrue(control.isArmedLabelShown());
        control.update(OFF);
        assertFalse(control.isOn());
        assertFalse(control.isToggleEnabled());
        assertFalse(control.isArmedLabelShown());
        assertEquals(List.of(true, false), choices);
    }

    @Test
    @DisplayName("a client refusal keeps it off and shows the reason")
    void clientRefusalKeepsItOff() {
        UnsafeModeControl control = new UnsafeModeControl();
        control.setSetter(on -> { if (on) throw new IllegalStateException("Unsafe mode unavailable: changed"); });
        control.setConfirmer(message -> true);
        control.update(ON);
        control.checkbox().doClick();
        assertFalse(control.isOn());
        assertFalse(control.isArmedLabelShown());
        assertEquals("Unsafe mode unavailable: changed", control.reasonText());
    }

    @Test
    @DisplayName("the extension's sources use 'unsafe mode', never the old name")
    void oldNameAppearsNowhere() throws IOException {
        Path main = Path.of("src", "main");
        String old = "explor" + "atory";
        try (Stream<Path> files = Files.walk(main)) {
            for (Path f : (Iterable<Path>) files.filter(Files::isRegularFile)::iterator) {
                String text = new String(Files.readAllBytes(f), StandardCharsets.UTF_8).toLowerCase();
                assertFalse(text.contains(old), f.toString());
            }
        }
    }
}
