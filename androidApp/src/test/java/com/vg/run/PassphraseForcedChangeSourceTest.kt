package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A vault on the strict level whose passphrase the app's own keys cannot type must choose a
 * new passphrase right after the unlock (owner decision 2026-12-22), so that "Use the phone's
 * keyboard" ends for everybody. The decision is shared and unit-tested there
 * (PassphraseChangeGateTest); here:
 *
 *  - the route half of it on Android, which is a pure function (`sessionRouteFor`), and its
 *    place behind the move states;
 *  - the wiring on BOTH platforms, read from the sources: the fact is taken from the
 *    credential in hand where the vault opens and lives in RAM only; one decision is asked
 *    at the unlock, at the forced level gate's exit and before the contact list; the forced
 *    screen has no Cancel and no way into the session; a finished change clears the fact,
 *    and so does the end of the session.
 *
 * Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL for the wiring: the screens need a real Android / iOS runtime this JVM tier
 * does not have. The walk through the app is e2e-tests/tests/adhoc/passphrase-forced-change.spec.ts.
 */
class PassphraseForcedChangeSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    private fun flat(rel: String): String = flatten(SourcePins.stripped(rel))
    private fun flatten(text: String): String = text.replace(Regex("\\s+"), " ")
    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    private val viewModel = flat(SourcePins.RUN_VIEW_MODEL)
    private val mainActivity = flat(SourcePins.MAIN_ACTIVITY)
    private val appState = flatten(stripComments(iosAppStateSources()))
    private val contentView = flat(ios + "ContentView.swift")

    /** The whole of each platform's answer to "must this session change its passphrase now". */
    private val androidDecision =
        "fun mustChangePassphraseNow(): Boolean = sessionPassphraseLacksKeys && PassphraseChangeGate.mustChange( " +
            "strictLevel = ownKeysStrictNow(), acceptedLacksKeys = sessionPassphraseLacksKeys, )"
    private val iPhoneDecision =
        "fun mustChangePassphrase(acceptedLacksKeys: Boolean): Boolean = " +
            "PassphraseChangeGate.mustChange(ownKeysComposer(), acceptedLacksKeys)"

    // --- the route decision (Android), pure ------------------------------------------------

    @Test
    fun theLevelGatesKeepTheirPrecedence() {
        for (must in listOf(false, true)) {
            assertEquals("protection_setup", sessionRouteFor("protection_setup", mustChangePassphrase = must))
            assertEquals("protection_forced", sessionRouteFor("protection_forced", mustChangePassphrase = must))
        }
    }

    @Test
    fun aSessionOnItsWayToTheContactListIsHeld_andOnlyWhenItMustChange() {
        assertEquals("passphrase_forced", sessionRouteFor("contacts", mustChangePassphrase = true))
        assertEquals("contacts", sessionRouteFor("contacts", mustChangePassphrase = false))
    }

    @Test
    fun theMoveStatesComeBeforeTheGate_asBeforeTheLevelGates() {
        assertEquals("move_frozen", moveAwarePostUnlockRoute("passphrase_forced", moveFrozen = true, pendingMoveImport = false))
        assertEquals("move_import", moveAwarePostUnlockRoute("passphrase_forced", moveFrozen = false, pendingMoveImport = true))
        assertEquals("passphrase_forced", moveAwarePostUnlockRoute("passphrase_forced", moveFrozen = false, pendingMoveImport = false))
    }

    // --- the fact: from the credential in hand, RAM only -----------------------------------

    @Test
    fun android_theFactIsSetFromTheCredentialInHand_whereTheVaultOpens() {
        assertTrue(
            "the lock screen notes the accepted credential before the session starts and routes",
            flat(main + "PinEntryScreen.kt").contains(
                "viewModel.noteOpeningCredential(credential) viewModel.onVaultOpened(result.vault) onUnlocked()",
            ),
        )
        assertTrue(
            "the recovery screen does the same with what was submitted",
            flat(main + "RecoveryEntryScreen.kt").contains(
                "viewModel.noteOpeningCredential(submittedCredential) viewModel.onVaultOpened(outcome.vault) onRecovered()",
            ),
        )
        assertTrue(
            viewModel.contains(
                "fun noteOpeningCredential(accepted: String) { sessionPassphraseLacksKeys = PassphraseChangeGate.lacksKeys(accepted) }",
            ),
        )
        // Nobody else can set it, and nothing but the three clears and the one setter writes it.
        assertTrue(viewModel.contains("var sessionPassphraseLacksKeys: Boolean = false private set"))
        assertEquals(4, count(viewModel, "sessionPassphraseLacksKeys = "))
        assertEquals(3, count(viewModel, "sessionPassphraseLacksKeys = false"))
    }

    @Test
    fun iPhone_theFactIsSetFromTheCredentialInHand_beforeTheSessionShows() {
        // unlock(): on the main actor, before didOpenVault() flips isUnlocked.
        assertTrue(
            appState.contains(
                "self.passphraseLacksKeys = outcome == .opened && !endsSetUp && " +
                    "PassphraseChangeGate.shared.lacksKeys(accepted: pin) if outcome == .opened { self.didOpenVault()",
            ),
        )
        // recoverWithCode(): the same, before its own isUnlocked = true.
        assertTrue(
            appState.contains(
                "self.passphraseLacksKeys = outcome == .opened && " +
                    "PassphraseChangeGate.shared.lacksKeys(accepted: credential) if outcome == .opened { self.isUnlocked = true",
            ),
        )
        assertTrue(appState.contains("@Published private(set) var passphraseLacksKeys = false"))
        assertTrue(appState.contains("func passphraseChangeDone() { passphraseLacksKeys = false }"))
        // The declaration, the two setters above and the three clears: nothing else writes it.
        assertEquals(6, count(appState, "passphraseLacksKeys = "))
        assertEquals(4, count(appState, "passphraseLacksKeys = false"))
    }

    @Test
    fun theFirstSetUpDoesNotSetIt_onEitherPlatform() {
        // Android: set-up opens its new vault itself, without the lock screen.
        assertEquals(0, count(flat(main + "PinSetupScreen.kt"), "noteOpeningCredential"))
        // iPhone: set-up closes with unlock(); every one of those says so, and the lock screen's does not.
        val setup = flat(ios + "PinSetupView.swift")
        assertEquals(3, count(setup, "appState.unlock(pin:"))
        assertEquals(3, count(setup, ", endsSetUp: true) {"))
        assertEquals(0, count(flat(ios + "PinEntryView.swift"), "endsSetUp"))
    }

    @Test
    fun theFactIsNeverStoredOrLogged_andNeverTakenFromTheStoredFlag() {
        val androidLines = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL).lines().filter { it.contains("sessionPassphraseLacksKeys") }
        val iosLines = stripComments(iosAppStateSources()).lines().filter { it.contains("passphraseLacksKeys") }
        assertTrue(androidLines.isNotEmpty() && iosLines.isNotEmpty())
        for (line in androidLines + iosLines) {
            for (sink in listOf("LogBuffer", "Log.", "platformLog", "print(", "putBoolean", "Prefs", "UserDefaults", "kvPut", "KeyValueStore")) {
                assertFalse("$sink in: $line", line.contains(sink))
            }
            assertFalse("never from the stored flag: $line", line.contains("OwnKeyboardStore"))
        }
        // The decision's inputs on both platforms: the level as read now, and the RAM fact.
        assertTrue(viewModel.contains(androidDecision))
        assertTrue(flat("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt").contains(iPhoneDecision))
        assertTrue(
            contentView.contains(
                "private var needsForcedPassphraseChange: Bool { appState.passphraseLacksKeys && " +
                    "appState.controller.mustChangePassphrase(acceptedLacksKeys: appState.passphraseLacksKeys) }",
            ),
        )
    }

    @Test
    fun theDecisionNeverAsksForTheCredentialMode_onEitherPlatform() {
        // isPassphraseMode() answers "PIN" when the store cannot be read for a moment: in the
        // decision, one failed read at the unlock (Android) or at any redraw (iPhone) would
        // open the session past the gate. The fact already implies a passphrase (a PIN always
        // fits the keys), so nothing on the way from the fact to the route may ask for it.
        val mode = Regex("""(?i)passphraseMode""")
        fun assertNoMode(what: String, text: String) {
            assertTrue("$what: this guard must never scan nothing", text.isNotBlank())
            assertFalse("$what asks for the credential mode", mode.containsMatchIn(text))
        }
        // Shared: the pure decision has two inputs.
        val gate = flat("shared/src/commonMain/kotlin/com/vg/run/PassphraseChangeGate.kt")
        assertTrue(
            gate.contains("fun mustChange(strictLevel: Boolean, acceptedLacksKeys: Boolean): Boolean = strictLevel && acceptedLacksKeys"),
        )
        assertNoMode("PassphraseChangeGate", gate)
        // Android: the view model's answer, the route decision, and the gate's own route.
        assertNoMode("RunViewModel.mustChangePassphraseNow", viewModel.substringAfter("fun mustChangePassphraseNow()").substringBefore(" var messageManager"))
        assertEquals(1, count(viewModel, "fun mustChangePassphraseNow()"))
        assertEquals(1, count(viewModel, androidDecision + " var messageManager"))
        val activity = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        assertNoMode("postUnlockRoute", functionBody(activity, "internal fun postUnlockRoute("))
        assertNoMode("sessionRouteFor", activity.substringAfter("internal fun sessionRouteFor(").substringBefore("private fun LockCountdownOverlay("))
        assertNoMode("the passphrase_forced route", braceBody(activity, activity.indexOf('{', activity.indexOf("composable(Routes.PASSPHRASE_FORCED) {"))))
        // iPhone: the controller's answer, ContentView's condition, and the gate's branch.
        val controller = flat("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
        assertEquals(1, count(controller, "fun mustChangePassphrase("))
        assertEquals("the whole decision, up to the next declaration", 1, count(controller, "$iPhoneDecision fun "))
        assertNoMode("IosAppController.mustChangePassphrase", iPhoneDecision)
        assertNoMode(
            "ContentView.needsForcedPassphraseChange",
            functionBody(SourcePins.stripped(ios + "ContentView.swift"), "private var needsForcedPassphraseChange: Bool"),
        )
        assertNoMode(
            "ContentView's gate branch",
            contentView.substringAfter("} else if appState.isUnlocked && needsForcedPassphraseChange {")
                .substringBefore("} else if appState.isUnlocked { unlockedRoot"),
        )
    }

    // --- the gate precedes the contact list -------------------------------------------------

    @Test
    fun android_oneDecisionIsAskedAtTheUnlock_atTheGatesExits_andBeforeTheContactList() {
        val decision = flatten(functionBody(SourcePins.stripped(SourcePins.MAIN_ACTIVITY), "internal fun postUnlockRoute("))
        assertTrue(decision.contains("val protectionRoute = protectionRouteFor(stored, lock)"))
        assertTrue(
            decision.contains(
                "sessionRouteFor( protectionRoute, " +
                    "mustChangePassphrase = protectionRoute == Routes.CONTACTS && viewModel.mustChangePassphraseNow(), )",
            ),
        )
        // The declaration and ten askers: the lock screen, the recovery screen, the forced
        // level gate's exit, this gate's own exit, the contact list's entry, and the screens
        // that used to leave straight for the contact list (move import: imported and
        // skipped; both move screens' unfreeze; the one-time chooser).
        assertEquals(11, count(mainActivity, "postUnlockRoute("))
        assertEquals("nobody routes on half of the decision", 2, count(mainActivity, "protectionRouteFor("))
        assertEquals(2, count(mainActivity, "sessionRouteFor("))
        assertEquals(
            2,
            count(
                mainActivity,
                "val next = moveAwarePostUnlockRoute( postUnlockRoute(viewModel, deviceLockState(activity)), " +
                    "moveFrozen = viewModel.moveManager.isFrozen(), pendingMoveImport = viewModel.pendingMoveHandle != null, ) " +
                    "navController.navigateClearing(next, upTo = Routes.PIN)",
            ),
        )
        // The contact list asks again on entry and leaves for either gate.
        val contacts = mainActivity.substringAfter("composable(Routes.CONTACTS) {").substringBefore("ContactListScreen(")
        assertTrue(
            contacts.contains(
                "val next = contactListEntryRoute( postUnlockRoute( viewModel, deviceLockState(activity), ), " +
                    "mustChangePassphrase = viewModel.mustChangePassphraseNow(), ) if (next != Routes.CONTACTS) {",
            ),
        )
        assertTrue(contacts.contains("navController.navigateClearing(next, upTo = Routes.CONTACTS)"))
    }

    @Test
    fun theContactListHoldsThePassphraseGateOnItsOwn_whateverTheLevelRouteSaid() {
        // With the level unreadable the level route answers the chooser, and the decision
        // never gets to the passphrase question: the entry check asks it itself.
        for (levelRoute in listOf("contacts", "protection_setup", "passphrase_forced")) {
            assertEquals("level route $levelRoute", "passphrase_forced", contactListEntryRoute(levelRoute, mustChangePassphrase = true))
        }
        // The level gates, as before: the forced level change first, and the chooser's
        // (ambiguous) answer never bounces anyone out of the list.
        for (must in listOf(false, true)) {
            assertEquals("protection_forced", contactListEntryRoute("protection_forced", mustChangePassphrase = must))
        }
        assertEquals("contacts", contactListEntryRoute("protection_setup", mustChangePassphrase = false))
        assertEquals("contacts", contactListEntryRoute("contacts", mustChangePassphrase = false))
        // The decision said the gate while the direct question says no (the fact was cleared
        // in between, or the level turned readable and is lower): the direct question stands.
        assertEquals("contacts", contactListEntryRoute("passphrase_forced", mustChangePassphrase = false))
    }

    @Test
    fun theChooserHandsOnToWhatTheDecisionSays_andNeverToItself() {
        for (must in listOf(false, true)) {
            for (route in listOf("protection_forced", "passphrase_forced")) {
                assertEquals(route, afterChooserRoute(route, mustChangePassphrase = must))
            }
        }
        assertEquals("contacts", afterChooserRoute("contacts", mustChangePassphrase = false))
        // The two answers come from two store reads. The level read a lower level while the
        // direct question failed toward strict: the gate holds, as at the contact list's entry,
        // so the list is never composed first.
        assertEquals("passphrase_forced", afterChooserRoute("contacts", mustChangePassphrase = true))
        // The level still reads as "not chosen": on, as before, unless the passphrase gate holds.
        assertEquals("contacts", afterChooserRoute("protection_setup", mustChangePassphrase = false))
        assertEquals("passphrase_forced", afterChooserRoute("protection_setup", mustChangePassphrase = true))
    }

    @Test
    fun android_noScreenLeavesStraightForTheContactList_pastTheDecision() {
        // The move screens (a frozen vault skipped every gate at its unlock) and the chooser.
        assertEquals(4, count(mainActivity, "navController.resetTo(postUnlockRoute(viewModel, deviceLockState(activity)))"))
        for (exit in listOf("onImported", "onSkipped")) {
            assertEquals(1, count(mainActivity, "$exit = { navController.resetTo(postUnlockRoute(viewModel, deviceLockState(activity))) }"))
        }
        assertEquals(2, count(mainActivity, "onUnfrozen = { navController.resetTo(postUnlockRoute(viewModel, deviceLockState(activity))) }"))
        assertEquals(2, count(mainActivity, "onUnfrozen = {"))
        assertTrue(
            mainActivity.contains(
                "onDone = { val next = afterChooserRoute( postUnlockRoute(viewModel, deviceLockState(activity)), " +
                    "mustChangePassphrase = viewModel.mustChangePassphraseNow(), ) " +
                    "navController.navigateClearing(next, upTo = Routes.PROTECTION_SETUP) }",
            ),
        )
        // Nobody names the contact list as a destination: it is only ever an ANSWER (of the
        // pure route functions, and of the set-up, which makes its vault on the app's keys).
        assertEquals(0, count(mainActivity, "resetTo(Routes.CONTACTS)"))
        assertEquals(0, count(mainActivity, "navigateClearing(Routes.CONTACTS"))
        assertEquals(0, count(mainActivity, "navigate(Routes.CONTACTS"))
    }

    @Test
    fun aFinishedChangeCannotComeBackToTheGate() {
        // Every way to the gate asks mustChangePassphraseNow(), directly or through the
        // decision, and that answer starts with the RAM fact: once a finished change has
        // cleared it (before the screen hands on: aFinishedChangeClearsTheFact…), no store
        // read can say "forced" again in this session.
        assertTrue(viewModel.contains("fun mustChangePassphraseNow(): Boolean = sessionPassphraseLacksKeys && "))
        // The route is named as a destination by the three pure functions only; the rest is
        // its declaration and its own exit (two).
        assertEquals(6, count(mainActivity, "Routes.PASSPHRASE_FORCED"))
        for (pure in listOf("contactListEntryRoute", "afterChooserRoute", "sessionRouteFor")) {
            val body = mainActivity.substringAfter("internal fun $pure(").substringBefore("else -> Routes.CONTACTS }")
            assertEquals("$pure names it once, and only when it must change", 1, count(body, "Routes.PASSPHRASE_FORCED"))
            assertTrue(pure, body.contains("mustChangePassphrase -> Routes.PASSPHRASE_FORCED"))
        }
    }

    @Test
    fun theGateWritesNoLogLineOfItsOwn() {
        // The screen is shown for one reason only (the passphrase holds a character the app's
        // keys cannot type), so ANY line that belongs to it, whatever its wording, tells that
        // reason to whoever reads the log. Every log call in the gate's code, on both platforms:
        val activity = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        val gateScreen = flatten(
            braceBody(activity, activity.indexOf('{', activity.indexOf("composable(Routes.PASSPHRASE_FORCED) {"))),
        )
        val decision = flatten(functionBody(activity, "internal fun postUnlockRoute("))
        val iPhone = contentView.substringAfter("} else if appState.isUnlocked && needsForcedPassphraseChange {")
            .substringBefore("} else if appState.isUnlocked { unlockedRoot")
        val call = Regex("""LogBuffer(?:\.shared)?\.append\(""")
        assertEquals("the forced screen logs nothing on Android", 0, call.findAll(gateScreen).count())
        assertEquals("the forced screen logs nothing on iPhone", 0, call.findAll(iPhone).count())
        // The decision keeps the forced LEVEL change's line (another gate, another cause) only.
        assertEquals(1, call.findAll(decision).count())
        assertTrue(decision.contains("LogBuffer.append(\"W\", \"ProtectionLevel\""))
        // The contact list's entry check turns the session to either gate. Its one line is
        // written for the level gate only: for this gate it would stand alone in the log
        // (the level gate writes its own line first), and so name it.
        val entry = flatten(activity.substringAfter("composable(Routes.CONTACTS) {").substringBefore("ContactListScreen("))
        assertEquals(1, call.findAll(entry).count())
        assertTrue(
            entry.contains(
                "if (next != Routes.CONTACTS) { if (next == Routes.PROTECTION_FORCED) { LogBuffer.append(",
            ),
        )
        for (source in listOf(flatten(activity), contentView, appState)) {
            assertFalse("no log tag of the gate's own anywhere", source.contains("\"PassphraseGate\""))
        }
    }

    @Test
    fun theChangeScreenTakesAPassphrase_whenTheSessionsFactIsSet_withoutAskingTheModeStore() {
        // isPassphraseMode() answers "PIN" when the store cannot be read for a moment: the
        // digit keypad, with no way to the phone's keyboard, for a passphrase that has just
        // opened the vault. The fact stands first, so that read is not even made.
        assertTrue(
            flat(main + "ChangePinScreen.kt").contains(
                "val currentIsPassphrase = remember { viewModel.sessionPassphraseLacksKeys || viewModel.vaultSelector.isPassphraseMode() }",
            ),
        )
        assertEquals(1, count(flat(main + "ChangePinScreen.kt"), "isPassphraseMode()"))
        val iPhone = flat(ios + "ChangePinView.swift")
        assertTrue(iPhone.contains("currentIsPassphrase = appState.passphraseLacksKeys || appState.controller.isPassphraseMode()"))
        assertEquals(1, count(iPhone, "isPassphraseMode()"))
        // SAME mode: what is chosen is of the current kind, so a passphrase too.
        assertTrue(flat(main + "ChangePinScreen.kt").contains("CredentialChangeTarget.SAME -> currentIsPassphrase"))
        assertTrue(iPhone.contains("case .same: return currentIsPassphrase"))
    }

    @Test
    fun iPhone_theGateStandsAfterTheLevelGates_andBeforeTheContactList() {
        val frozen = contentView.indexOf("} else if appState.isUnlocked && appState.isMoveFrozen {")
        val import = contentView.indexOf("} else if appState.isUnlocked, let handle = appState.pendingMoveHandle {")
        val chooser = contentView.indexOf("} else if appState.isUnlocked && needsProtectionChoice {")
        val level = contentView.indexOf("} else if appState.isUnlocked && needsForcedProtection {")
        val gate = contentView.indexOf("} else if appState.isUnlocked && needsForcedPassphraseChange {")
        val session = contentView.indexOf("} else if appState.isUnlocked { unlockedRoot")
        assertTrue(listOf(frozen, import, chooser, level, gate, session).all { it >= 0 })
        assertEquals(listOf(frozen, import, chooser, level, gate, session), listOf(frozen, import, chooser, level, gate, session).sorted())
        assertEquals("one way into the session from the root", 1, count(contentView.substring(frozen, session + 60), "unlockedRoot"))
    }

    // --- the forced screen: the change screen, no Cancel, no way into the session -----------

    @Test
    fun android_theForcedScreenIsTheChangeScreen_notCancellable_andBackLeavesTheApp() {
        val open = SourcePins.stripped(SourcePins.MAIN_ACTIVITY).let { src -> src to src.indexOf("composable(Routes.PASSPHRASE_FORCED) {") }
        assertTrue(open.second >= 0)
        val route = flatten(braceBody(open.first, open.first.indexOf('{', open.second)))
        assertTrue(
            route.contains(
                "ChangeCredentialScreen( viewModel = viewModel, target = CredentialChangeTarget.SAME, " +
                    "onDone = { leaveIfNoLongerForced() }, onCancel = { }, cancellable = false, " +
                    "onBusyChanged = { busy -> changeInFlight = busy }, " +
                    "explanation = stringResource(R.string.pin_change_forced_own_keys_notice), )",
            ),
        )
        // Leaving asks the one decision; nothing here names the contact list.
        assertTrue(route.contains("val next = postUnlockRoute(viewModel, deviceLockState(activity)) if (next == Routes.PASSPHRASE_FORCED) { false }"))
        assertEquals(0, count(route, "Routes.CONTACTS"))
        assertEquals(0, count(route, "popBackStack"))
        // BACK: swallowed while a write is in flight, else out of the app. Never dead, never in
        // (it does not even ask the decision: only the finished change does, through onDone).
        assertTrue(route.contains("BackHandler(enabled = true) { if (!changeInFlight) activity.finish() }"))
        assertEquals("the decision is asked on leaving by the finished change only", 2, count(route, "leaveIfNoLongerForced"))
        assertEquals(1, count(route, "activity.finish()"))
        assertTrue(flat(main + "Routes.kt").contains("const val PASSPHRASE_FORCED = \"passphrase_forced\""))
    }

    @Test
    fun iPhone_theForcedScreenIsTheChangeView_notCancellable_withNoDismissal() {
        val gate = contentView.substringAfter("} else if appState.isUnlocked && needsForcedPassphraseChange {")
            .substringBefore("} else if appState.isUnlocked { unlockedRoot")
        assertTrue(
            gate.contains(
                "ChangeCredentialView( target: .same, onDone: { }, onCancel: { }, cancellable: false, " +
                    "explanation: L10n.pinChangeForcedOwnKeysNotice )",
            ),
        )
        assertEquals(0, count(gate, "unlockedRoot"))
        assertEquals(0, count(gate, "protectionForcedDone"))
        assertEquals(0, count(gate, "passphraseChangeDone"))
    }

    @Test
    fun theCancelIsNotDrawnWhenNotCancellable_onBothPlatforms() {
        assertTrue(Regex("""if \(cancellable\) \{ Text\( text = stringResource\(R\.string\.common_cancel\)""").containsMatchIn(flat(main + "ChangePinScreen.kt")))
        assertTrue(flat(ios + "ChangePinView.swift").contains("if cancellable { Button(L10n.commonCancel)"))
    }

    @Test
    fun theExplanationHasOneIdOnBothPlatforms_andStandsAboveTheFirstStepOnly() {
        val android = flat(main + "ChangePinScreen.kt")
        assertTrue(android.contains("if (explanation != null && step == ChangeStep.ENTER_CURRENT) {"))
        assertEquals(1, count(android, "Modifier.testTag(\"passphrase_change_forced_notice\")"))
        assertTrue("above the prompt", android.indexOf("passphrase_change_forced_notice") < android.indexOf("Modifier.testTag(\"pin_prompt\")"))
        val iPhone = flat(ios + "ChangePinView.swift")
        assertTrue(iPhone.contains("if let explanation = explanation, step == .enterCurrent {"))
        assertEquals(1, count(iPhone, ".accessibilityIdentifier(\"passphrase_change_forced_notice\")"))
        assertTrue("above the prompt", iPhone.indexOf("passphrase_change_forced_notice") < iPhone.indexOf(".accessibilityIdentifier(\"pin_prompt\")"))
        // Off by default: every other caller of the change screen shows none.
        assertTrue(android.contains("explanation: String? = null,"))
        assertTrue(iPhone.contains("var explanation: String? = nil"))
        assertEquals("one caller", 1, count(mainActivity, "explanation = "))
        assertEquals("one caller", 1, count(contentView, "explanation: "))
    }

    @Test
    fun theCurrentStepOffersThePhoneKeyboard_whenTheSessionsPassphraseIsKnownNotToFit() {
        // Whatever the stored flag says: the forced change must never ask for a current
        // passphrase that cannot be typed.
        assertTrue(
            flat(main + "ChangePinScreen.kt").contains(
                "val ownKeyboardProven = remember { OwnKeyboardStore.proven(context) && !viewModel.sessionPassphraseLacksKeys }",
            ),
        )
        assertTrue(flat(ios + "ChangePinView.swift").contains("if appState.passphraseLacksKeys { ownKeyboardProven = false }"))
    }

    // --- clearing: a finished change, and the end of the session ----------------------------

    @Test
    fun aFinishedChangeClearsTheFact_beforeTheScreenHandsOn() {
        val android = flat(main + "ChangePinScreen.kt")
        val success = android.indexOf("VaultSelector.ChangePinResult.SUCCESS -> {")
        val wrong = android.indexOf("VaultSelector.ChangePinResult.WRONG_CURRENT -> {")
        assertTrue(success in 0 until wrong)
        val branch = android.substring(success, wrong)
        val cleared = branch.indexOf("viewModel.passphraseChangeDone()")
        assertTrue("cleared on success", cleared >= 0)
        assertTrue("after the new passphrase is noted", branch.indexOf("OwnKeyboardStore.noteAccepted(context, cred)") in 0 until cleared)
        assertTrue("before onDone, which routes on it", cleared < branch.indexOf("onDone()"))
        assertEquals("on success only", 1, count(android, "passphraseChangeDone()"))
        assertTrue(viewModel.contains("fun passphraseChangeDone() { sessionPassphraseLacksKeys = false }"))

        val iPhone = flat(ios + "ChangePinView.swift")
        val iosSuccess = iPhone.indexOf("case .success:")
        val iosWrong = iPhone.indexOf("case .wrongCurrent:")
        assertTrue(iosSuccess in 0 until iosWrong)
        val iosBranch = iPhone.substring(iosSuccess, iosWrong)
        val iosCleared = iosBranch.indexOf("appState.passphraseChangeDone()")
        assertTrue("cleared on success", iosCleared >= 0)
        assertTrue("after the new passphrase is noted", iosBranch.indexOf("OwnKeyboardStore.noteAccepted(cred)") in 0 until iosCleared)
        assertTrue("before onDone", iosCleared < iosBranch.indexOf("onDone()"))
        assertEquals("on success only", 1, count(iPhone, "passphraseChangeDone()"))
    }

    @Test
    fun theEndOfTheSessionClearsTheFact_lockAndWipe() {
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertTrue(functionBody(vm, "private fun lockSession(").contains("sessionPassphraseLacksKeys = false"))
        assertTrue(functionBody(vm, "fun performEmergencyWipe(").contains("sessionPassphraseLacksKeys = false"))
        val swift = stripComments(iosAppStateSources())
        assertTrue(functionBody(swift, "func lock() {").contains("passphraseLacksKeys = false"))
        assertTrue(functionBody(swift, "func emergencyWipe(").contains("passphraseLacksKeys = false"))
    }
}
