package ca.yorku.triagedesk.casemgmt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import ca.yorku.triagedesk.domain.Verdict;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The complete state x action matrix of the case lifecycle (State pattern, C13), plus the
 * input rules for close and escalate, reopening, and {@link CaseState#fromName}.
 */
class CaseStateMatrixTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-30T12:00:00Z"), ZoneOffset.UTC);
    private static final List<String> STATES = List.of(
            NewState.NAME, InvestigatingState.NAME, EscalatedState.NAME, ClosedState.NAME);

    private static Case newCase() {
        SecurityEvent e = SecurityEvent.builder("e1", "t", Instant.parse("2026-10-28T09:00:00Z")).build();
        Finding f = new Finding("d", "t", Severity.HIGH, "203.0.113.7", null, null, null, null, null, List.of(e));
        return new Case("CASE-0001", "t", List.of(f), CLOCK);
    }

    /** A case driven through real transitions into the given state. */
    static Case caseIn(String state) {
        Case c = newCase();
        switch (state) {
            case NewState.NAME -> { }
            case InvestigatingState.NAME -> c.startInvestigation();
            case EscalatedState.NAME -> {
                c.startInvestigation();
                c.escalate("needs L2");
            }
            case ClosedState.NAME -> c.close("benign", "scheduled scan");
            default -> throw new IllegalArgumentException(state);
        }
        assertEquals(state, c.getState().name());
        return c;
    }

    /** Applies an action with valid input, so only the state decides whether it is allowed. */
    static void apply(Case c, String action) {
        switch (action) {
            case CaseActions.START -> c.startInvestigation();
            case CaseActions.ESCALATE -> c.escalate("needs L2");
            case CaseActions.CLOSE -> c.close("true_positive", "contained");
            case CaseActions.REOPEN -> c.reopen();
            default -> throw new IllegalArgumentException(action);
        }
    }

    @ParameterizedTest(name = "{0} + {1} -> {2}")
    @DisplayName("Every state x action combination either moves to the expected state or is refused unchanged")
    @CsvSource({
            // state,        action,   next state (empty = refused), history suffix
            "NEW,           start,    INVESTIGATING, Investigation started",
            "NEW,           escalate, ,              ",
            "NEW,           close,    CLOSED,        Closed as TRUE_POSITIVE: contained",
            "NEW,           reopen,   ,              ",
            "INVESTIGATING, start,    ,              ",
            "INVESTIGATING, escalate, ESCALATED,     Escalated: needs L2",
            "INVESTIGATING, close,    CLOSED,        Closed as TRUE_POSITIVE: contained",
            "INVESTIGATING, reopen,   ,              ",
            "ESCALATED,     start,    ,              ",
            "ESCALATED,     escalate, ,              ",
            "ESCALATED,     close,    CLOSED,        Closed as TRUE_POSITIVE: contained",
            "ESCALATED,     reopen,   ,              ",
            "CLOSED,        start,    ,              ",
            "CLOSED,        escalate, ,              ",
            "CLOSED,        close,    ,              ",
            "CLOSED,        reopen,   INVESTIGATING, Reopened",
    })
    void stateActionMatrix(String state, String action, String expectedNext, String historySuffix) {
        Case c = caseIn(state);
        int historyBefore = c.getHistory().size();
        Verdict resolutionBefore = c.getResolution();
        CaseState stateBefore = c.getState();

        if (expectedNext != null) {
            apply(c, action);

            assertEquals(expectedNext, c.getState().name());
            assertEquals(historyBefore + 1, c.getHistory().size(), "exactly one history entry per transition");
            String last = c.getHistory().get(c.getHistory().size() - 1);
            assertTrue(last.startsWith("[2026-10-30T12:00:00Z] "), last);
            assertTrue(last.endsWith(historySuffix), last);
        } else {
            InvalidTransitionException ex = assertThrows(InvalidTransitionException.class, () -> apply(c, action));

            List<String> allowed = stateBefore.allowedActions();
            assertTrue(ex.getMessage().contains("that is " + state), ex.getMessage());
            assertTrue(ex.getMessage().endsWith("Allowed: " + String.join(", ", allowed)), ex.getMessage());
            for (String a : allowed) {
                assertTrue(ex.getMessage().contains(a), ex.getMessage());
            }
            assertSame(stateBefore, c.getState(), "state unchanged");
            assertEquals(historyBefore, c.getHistory().size(), "history unchanged");
            assertEquals(resolutionBefore, c.getResolution(), "resolution unchanged");
        }
    }

    static Stream<Arguments> allowedActionsPerState() {
        return Stream.of(
                Arguments.of(NewState.NAME, List.of(CaseActions.START, CaseActions.CLOSE)),
                Arguments.of(InvestigatingState.NAME, List.of(CaseActions.ESCALATE, CaseActions.CLOSE)),
                Arguments.of(EscalatedState.NAME, List.of(CaseActions.CLOSE)),
                Arguments.of(ClosedState.NAME, List.of(CaseActions.REOPEN)));
    }

    @ParameterizedTest(name = "{0} allows {1}")
    @MethodSource("allowedActionsPerState")
    @DisplayName("allowedActions() lists exactly the actions that succeed in that state (used to enable GUI buttons)")
    void allowedActionsMatchWhatTheStateActuallyAccepts(String state, List<String> expected) {
        assertEquals(expected, CaseState.fromName(state).allowedActions());

        List<String> accepted = new ArrayList<>();
        for (String action : CaseActions.ALL) {
            Case c = caseIn(state);
            try {
                apply(c, action);
                accepted.add(action);
            } catch (InvalidTransitionException refused) {
                // expected for actions the state does not allow
            }
        }
        assertEquals(expected.stream().sorted().toList(), accepted.stream().sorted().toList());
    }

    @ParameterizedTest
    @ValueSource(strings = {"NEW", "INVESTIGATING", "ESCALATED", "CLOSED"})
    @DisplayName("fromName(name()) restores the same state class, and only CLOSED counts as closed")
    void fromNameRoundTrip(String name) {
        CaseState original = caseIn(name).getState();
        CaseState restored = CaseState.fromName(original.name());

        assertEquals(original.getClass(), restored.getClass());
        assertEquals(name, restored.name());
        assertEquals(name, restored.toString());
        assertEquals(name.equals(ClosedState.NAME), restored.isClosed());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"OPEN", "garbage", " CLOSED ", "Closed"})
    @DisplayName("fromName gives NEW for a missing or unknown state name (names are matched exactly)")
    void fromNameUnknownGivesNew(String name) {
        assertEquals(NewState.NAME, CaseState.fromName(name).name());
    }

    static Stream<String> closableStates() {
        return Stream.of(NewState.NAME, InvestigatingState.NAME, EscalatedState.NAME);
    }

    static Stream<Arguments> invalidCloseInput() {
        List<Arguments> rows = new ArrayList<>();
        for (String state : closableStates().toList()) {
            rows.add(Arguments.of(state, null, "comment", "true_positive, false_positive or benign"));
            rows.add(Arguments.of(state, "", "comment", "true_positive, false_positive or benign"));
            rows.add(Arguments.of(state, "maybe", "comment", "(got: maybe)"));
            rows.add(Arguments.of(state, "needs_review", "comment", "(got: needs_review)"));
            rows.add(Arguments.of(state, "benign", null, "comment is required"));
            rows.add(Arguments.of(state, "benign", "", "comment is required"));
            rows.add(Arguments.of(state, "benign", "  \t ", "comment is required"));
        }
        return rows.stream();
    }

    @ParameterizedTest(name = "{0}: close({1}, {2}) refused")
    @MethodSource("invalidCloseInput")
    @DisplayName("Closing needs a real resolution and a non-blank comment; a refused close leaves the case unchanged")
    void closeRequiresResolutionAndComment(String state, String resolution, String comment, String messagePart) {
        Case c = caseIn(state);
        int historyBefore = c.getHistory().size();

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> c.close(resolution, comment));

        assertTrue(ex.getMessage().contains(messagePart), ex.getMessage());
        assertEquals(state, c.getState().name());
        assertEquals(historyBefore, c.getHistory().size());
        assertNull(c.getResolution());
    }

    @ParameterizedTest(name = "close(\"{0}\") -> {1}")
    @CsvSource({
            "true_positive,    TRUE_POSITIVE",
            "tp,               TRUE_POSITIVE",
            "False Positive,   FALSE_POSITIVE",
            "' fp ',           FALSE_POSITIVE",
            "BENIGN,           BENIGN",
    })
    @DisplayName("A lenient resolution is accepted and stored; the comment is stripped in the history")
    void closeAcceptsLenientResolutions(String resolution, Verdict expected) {
        Case c = caseIn(InvestigatingState.NAME);

        c.close(resolution, "  blocked at firewall  ");

        assertTrue(c.isClosed());
        assertEquals(expected, c.getResolution());
        assertTrue(c.getHistory().get(c.getHistory().size() - 1).endsWith("Closed as " + expected + ": blocked at firewall"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "\t\n"})
    @DisplayName("Escalating needs a reason; a refused escalation leaves the case INVESTIGATING")
    void escalateRequiresReason(String reason) {
        Case c = caseIn(InvestigatingState.NAME);
        int historyBefore = c.getHistory().size();

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> c.escalate(reason));

        assertTrue(ex.getMessage().contains("reason is required"), ex.getMessage());
        assertEquals(InvestigatingState.NAME, c.getState().name());
        assertEquals(historyBefore, c.getHistory().size());
    }

    @Test
    @DisplayName("Escalating a NEW case is a state error even when the reason is missing (state is checked first)")
    void stateIsCheckedBeforeInput() {
        Case c = caseIn(NewState.NAME);

        assertThrows(InvalidTransitionException.class, () -> c.escalate(null));
        assertThrows(InvalidTransitionException.class, () -> caseIn(ClosedState.NAME).close(null, null));
    }

    @Test
    @DisplayName("Reopening clears the resolution and returns to INVESTIGATING, from where the case can be closed again differently")
    void reopenThenCloseAgain() {
        Case c = caseIn(EscalatedState.NAME);
        c.close("tp", "contained");
        assertEquals(Verdict.TRUE_POSITIVE, c.getResolution());

        c.reopen();

        assertEquals(InvestigatingState.NAME, c.getState().name());
        assertFalse(c.isClosed());
        assertNull(c.getResolution());
        assertTrue(c.getHistory().get(c.getHistory().size() - 1).endsWith("Reopened"));
        assertThrows(InvalidTransitionException.class, c::reopen, "reopen twice");

        c.escalate("new evidence");
        c.close("false positive", "it was the backup job");

        assertEquals(Verdict.FALSE_POSITIVE, c.getResolution());
        List<String> history = c.getHistory();
        assertEquals(List.of("Case created from 1 finding(s)", "Investigation started", "Escalated: needs L2",
                        "Closed as TRUE_POSITIVE: contained", "Reopened", "Escalated: new evidence",
                        "Closed as FALSE_POSITIVE: it was the backup job"),
                history.stream().map(h -> h.substring(h.indexOf("] ") + 2)).toList());
    }
}
