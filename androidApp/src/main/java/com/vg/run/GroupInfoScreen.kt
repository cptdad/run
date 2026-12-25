package com.vg.run

import android.text.format.DateFormat
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Date
import com.vg.run.ui.theme.avatarColor
import com.vg.run.ui.theme.RunBlack
import com.vg.run.ui.theme.RunError
import com.vg.run.ui.theme.RuneDanger
import com.vg.run.ui.theme.RunGrey
import com.vg.run.ui.theme.RunSurface
import com.vg.run.ui.theme.RunSurfaceAlt
import com.vg.run.ui.theme.RunWhite
import androidx.compose.ui.ExperimentalComposeUiApi

// ---------------------------------------------------------------------------
// GroupInfoScreen — member list and (for the admin) membership management.
//
// Security framing carried into the UI:
//   • Membership changes are admin-only by protocol (rosters are honored
//     only from the admin's channel) — so the management affordances are
//     simply absent for non-admins rather than disabled-but-promising.
//   • An unresolved member ("Not yet reachable") is shown as such: we hold
//     their memberId but no pairwise tag has bound it to one of our
//     contacts yet, so we can neither send to nor receive from them.
//   • Removal copy is honest: it stops future messages; it cannot recall
//     anything the member already received.
//   • Add-member states the IRL precondition (the newcomer must have paired
//     with every member) — the protocol cannot verify it; the admin vouches.
// ---------------------------------------------------------------------------

private data class MemberDisplay(
    val memberId: String,
    val contactId: String?,
    val alias: String,        // resolved alias, "You", or "Not yet reachable"
    val mnemonic: String,     // the user's PRIVATE memory of who this is ("" if none)
    val isSelf: Boolean,
    val isAdmin: Boolean,
    val resolved: Boolean,
    // Relay group own row: the "You" tag is shown next to the member's name.
    val youTag: Boolean = false,
)

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun GroupInfoScreen(
    viewModel: RunViewModel,
    groupId: String,
    onLeft: () -> Unit,
    onBack: () -> Unit,
) {
    val vault = viewModel.vault ?: return
    // Captured here (composable scope) — the "You"/"Not yet reachable" alias
    // fallbacks below run inside a `remember` calculation lambda, which is
    // @DisallowComposableCalls (stringResource can't be called there).
    val youLabel = stringResource(R.string.group_info_you)
    val notYetReachableLabel = stringResource(R.string.group_info_not_reachable)

    // Same fourth FAST control-cadence condition as GroupConversationScreen: this
    // screen is reached only from the group conversation and is drawn over it (since
    // 2026-11-30 in the same destination, like the sheet on iOS). Its own key, so the
    // order in which the two screens come and go never matters.
    DisposableEffect(groupId) {
        val screenKey = "info:$groupId"
        viewModel.setGroupConversationForeground(screenKey, open = true)
        onDispose { viewModel.setGroupConversationForeground(screenKey, open = false) }
    }

    var refreshKey by remember { mutableIntStateOf(0) }
    val group = remember(refreshKey) { vault.getGroup(groupId) }
    // Relay group (v2): members are not necessarily contacts; each is shown under the name the shared code resolved (`info.name`). The cheap
    // presence check is a plain vault read; the roster itself is read OFF the main thread
    // (a relay refresh holds the group's lock while it talks to the relay).
    val relay = remember(refreshKey) { viewModel.groupManager?.isRelayGroup(groupId) == true }
    var relayMembers by remember { mutableStateOf<List<MemberDisplay>>(emptyList()) }
    var relayEligible by remember { mutableStateOf<List<ContactListItem>>(emptyList()) }
    // Relay group, admin only: contacts invited but not members yet, shown under the members.
    var relayInvited by remember { mutableStateOf<List<ContactListItem>>(emptyList()) }
    // G-01: relay group, admin only: members whose removal is still under way (no roster without
    // them installed yet). Shown dimmed under the members, with no actions.
    var relayRemoving by remember { mutableStateOf<List<MemberDisplay>>(emptyList()) }
    // Rún 3.0 (spec 4 rule 6), relay group, admin only: members left out of the roster's wraps (or
    // lost by the relay) that are linked to a contact: each row offers "Invite again".
    // iOS sibling: GroupViews.swift inviteAgain.
    var relayInviteAgain by remember { mutableStateOf<List<MemberDisplay>>(emptyList()) }
    // Rún 3.0 (spec 13.6), the outgoing admin: the successor of the open hand-off, null without one.
    // While set the membership is frozen. iOS sibling: GroupViews.swift handoffPending.
    var handoffPending by remember { mutableStateOf<GroupV2MemberInfo?>(null) }
    // A hand-off is open at all (also when its successor is no longer listed): the cancel stays reachable.
    var handoffOpen by remember { mutableStateOf(false) }
    var showCancelHandoff by remember { mutableStateOf(false) }
    var handoffTooLate by remember { mutableStateOf(false) }
    // The relay group's member list has been read at least once (it is read off the main thread
    // and waits for the group's lock, which a relay call may hold for seconds).
    var relayLoaded by remember { mutableStateOf(false) }
    // DEBUG only (hook `debug_v3_group_state`): the e2e state string of a 3.0 group, null for any other.
    // Always null in a release build (the shared reader refuses there too). iOS sibling: GroupViews.swift.
    var debugV3State by remember { mutableStateOf<String?>(null) }
    // Relay group, admin only: per-member key renewal status (null for a non-admin) and the
    // renew button's state. Screen state only: gone with the screen, never logged.
    var keyStatus by remember { mutableStateOf<GroupV2KeyRenewalStatus?>(null) }
    var renewing by remember { mutableStateOf(false) }
    var renewResultRes by remember { mutableStateOf<Int?>(null) }
    val context = LocalContext.current
    LaunchedEffect(refreshKey, relay) {
        if (!relay) return@LaunchedEffect
        val gm = viewModel.groupManager ?: return@LaunchedEffect
        val (m, e, inv) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val infos = gm.relayGroupMembers(groupId)
            val shown = infos.map { info ->
                val contact = info.contactId?.let { vault.getContact(it) }
                val mnemonic = contact?.mnemonic ?: ""
                contact?.sharedSecret?.secureWipe()
                MemberDisplay(
                    memberId = info.memberId,
                    contactId = info.contactId,
                    alias = info.name,
                    mnemonic = mnemonic,
                    isSelf = info.isSelf,
                    isAdmin = info.isAdmin,
                    resolved = true,
                    youTag = info.isSelf,
                )
            }.sortedWith(compareByDescending<MemberDisplay> { it.isSelf }
                .thenByDescending { it.isAdmin }
                .thenBy { it.alias })
            // Add-picker candidates: the façade decides who can be invited now.
            val allRecords = vault.getAllContacts()
            val records = allRecords.filter { gm.canAddToRelayGroup(groupId, it.contactId) }
            val projected = records.map { it.toListItem() }
            // Invited, not yet members (oldest invite first). A contact deleted since is not
            // listed: its invite is withdrawn with it.
            val byId = allRecords.associateBy { it.contactId }
            // Never in both sections: a contact who joined between the two reads is a member.
            val memberContacts = shown.mapNotNull { it.contactId }.toSet()
            val invited = gm.relayGroupInvited(groupId).filter { it !in memberContacts }.mapNotNull { byId[it]?.toListItem() }
            allRecords.forEach { it.sharedSecret.secureWipe() }
            Triple(shown, projected, invited)
        }
        // Read with the member list, so it follows every refresh of it (a renewed key changes the
        // member id: match against this list). Takes no group lock, no relay call; off main anyway.
        keyStatus = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            try { gm.relayGroupKeyRenewal(groupId) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { null }
        }
        // G-01: read with the member list; plain view read, no group lock, no relay call.
        relayRemoving = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            gm.relayGroupMembersBeingRemoved(groupId).map { info ->
                MemberDisplay(
                    memberId = info.memberId,
                    contactId = info.contactId,
                    alias = info.name,
                    mnemonic = "",
                    isSelf = false,
                    isAdmin = info.isAdmin,
                    resolved = true,
                    youTag = false,
                )
            }
        }
        // Spec 4 rule 6 / 13.6: plain view reads, no group lock, no relay call; off main anyway.
        val (again, ho, hoOpen) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val memberContacts = m.mapNotNull { it.contactId }.toSet()
            val againRows = gm.relayGroupInviteAgain(groupId).mapNotNull { info ->
                val cid = info.contactId ?: return@mapNotNull null
                if (cid in memberContacts || inv.any { it.contactId == cid }) return@mapNotNull null
                MemberDisplay(
                    memberId = info.memberId,
                    contactId = cid,
                    alias = info.name,
                    mnemonic = "",
                    isSelf = false,
                    isAdmin = false,
                    resolved = true,
                    youTag = false,
                )
            }
            Triple(againRows, gm.relayGroupHandoffPending(groupId), gm.relayGroupHandoffOpen(groupId))
        }
        relayMembers = m
        relayEligible = e
        relayInvited = inv
        relayInviteAgain = again
        if (ho == null && !hoOpen) handoffTooLate = false
        handoffPending = ho
        handoffOpen = hoOpen
        relayLoaded = true
        if (BuildConfig.DEBUG) {
            debugV3State = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                try { debugV3GroupStateString(gm, groupId) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { null }
            }
        }
    }
    val members = remember(refreshKey) {
        if (relay) return@remember emptyList()
        val g = vault.getGroup(groupId) ?: return@remember emptyList()
        vault.getGroupMembers(groupId).map { m ->
            val isSelf = m.memberId == g.myMemberId
            // getContact() returns a full ContactRecord carrying a raw
            // sharedSecret. Project alias/mnemonic/resolved into locals, THEN wipe —
            // never let the record (or its secret) escape this scope.
            val contact = m.contactId?.let { vault.getContact(it) }
            val resolvedAlias = when {
                isSelf -> youLabel
                contact != null -> contact.alias
                else -> notYetReachableLabel
            }
            val mnemonic = contact?.mnemonic ?: ""
            val resolved = isSelf || contact != null
            contact?.sharedSecret?.secureWipe()
            MemberDisplay(
                memberId = m.memberId,
                contactId = m.contactId,
                alias = resolvedAlias,
                mnemonic = mnemonic,
                isSelf = isSelf,
                isAdmin = m.memberId == g.adminMemberId,
                resolved = resolved,
            )
        }.sortedWith(compareByDescending<MemberDisplay> { it.isSelf }
            .thenByDescending { it.isAdmin }
            .thenBy { it.alias })
    }
    val shownMembers = if (relay) relayMembers else members
    // Contacts that could be added: FULLY paired (sendable) and not a member.
    // getAllContacts() returns full ContactRecords, each carrying
    // a raw 32-byte sharedSecret (the legacy static-envelope key pre-image). Only
    // contactId/alias are read below, so project to the secret-free ContactListItem
    // and wipe every source record's secret before it goes out of scope — never
    // retain ContactRecord itself in remember state. Mirrors ContactListScreen.kt's
    // `toListItem()` pattern / ContactListItem.kt.
    val eligibleToAdd = remember(refreshKey) {
        if (relay) return@remember emptyList()
        val memberContactIds = vault.getGroupMembers(groupId).mapNotNull { it.contactId }.toSet()
        // Wipe the UNFILTERED source list — the filtered-out
        // records (the group's own members) still carry a live sharedSecret and
        // were previously left un-zeroed.
        val allRecords = vault.getAllContacts()
        val records = allRecords.filter {
            it.contactId !in memberContactIds && contactFullyPaired(vault, it.contactId)
        }
        val projected = records.map { it.toListItem() }
        allRecords.forEach { it.sharedSecret.secureWipe() }
        projected
    }
    // Rún 3.0: a WAITING contact (peer not updated yet) is not offered. iOS sibling: GroupViews.swift.
    val v3States by viewModel.contactV3States.collectAsState()
    val addCandidates = (if (relay) relayEligible else eligibleToAdd).filter { !contactV3Waiting(v3States, it.contactId) }

    // If we left / were removed, the group row is gone — exit the screen.
    // Run the navigation side-effect in a LaunchedEffect, NOT
    // inline. Calling onLeft() (popBackStack) directly in the composable body fires
    // DURING composition — Navigation-Compose warns against this (can double-pop or
    // re-run on every recomposition). Sibling GroupConversationScreen already does this.
    if (group == null) {
        LaunchedEffect(Unit) { onLeft() }
        return
    }

    var memberAction by remember { mutableStateOf<MemberDisplay?>(null) }
    var showAddPicker by remember { mutableStateOf(false) }
    var showLeaveConfirm by remember { mutableStateOf(false) }
    // "Leave group" was tapped before a relay group's member list had arrived: the choice between
    // the plain confirmation and "choose a successor" is made when it has.
    var leaveAsked by remember { mutableStateOf(false) }
    var makeAdminTarget by remember { mutableStateOf<MemberDisplay?>(null) }
    // Remove-from-group confirmation target (iOS sibling: GroupViews.swift removeTarget).
    var removeTarget by remember { mutableStateOf<MemberDisplay?>(null) }
    // Withdraw-invite confirmation target: an invited row the admin tapped.
    var withdrawTarget by remember { mutableStateOf<ContactListItem?>(null) }
    var showChooseAdmin by remember { mutableStateOf(false) }
    LaunchedEffect(relayLoaded, leaveAsked) {
        if (!relayLoaded || !leaveAsked) return@LaunchedEffect
        leaveAsked = false
        val g = vault.getGroup(groupId) ?: return@LaunchedEffect
        if (g.isAdmin && relayMembers.any { !it.isSelf && it.resolved }) showChooseAdmin = true
        else showLeaveConfirm = true
    }
    // Shown when transferAdmin returns false (the
    // chosen successor left between the sheet opening and the tap) instead of
    // leaving anyway, which would strand the group with a dead adminMemberId.
    var transferFailed by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    // Spec 13.6: an open hand-off freezes the membership; what the shared layer would refuse is off.
    val membershipFrozen = relay && groupMembershipFrozen(group.isAdmin, handoffOpen || handoffPending != null)

    // A roster applied by the background control sweep while this screen is open (admin
    // handed over, member added / removed / resolved) must show without closing and
    // reopening it: poll the shared roster stamp and re-read on a change. Skipped while
    // our own membership op runs (it refreshes when it finishes) and when the vault could
    // not be read. A vanished group re-reads too, which routes to onLeft above.
    val shownStamp by rememberUpdatedState(remember(refreshKey) { groupRosterStamp(vault, groupId) })
    val busy by rememberUpdatedState(working)
    // Relay group: members' names / admin role live in the relay group's own record, not in
    // the member rows the stamp covers, so every tick re-reads the roster instead.
    val relayNow by rememberUpdatedState(relay)
    // Relay group: state check, roster fetch, admin duties when the screen opens (blocking relay
    // call, off the main thread — the conversation screen does the same).
    LaunchedEffect(groupId, relay) {
        if (!relay) return@LaunchedEffect
        val gm = viewModel.groupManager ?: return@LaunchedEffect
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            try { gm.refreshRelayGroup(groupId) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { }
        }
        if (!busy) refreshKey++
    }
    LaunchedEffect(groupId) {
        while (true) {
            kotlinx.coroutines.delay(2_000)
            val now = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { groupRosterStamp(vault, groupId) }
            if (now != ROSTER_STAMP_UNAVAILABLE && (relayNow || now != shownStamp) && !busy) refreshKey++
        }
    }

    /** Runs a blocking membership operation off the main thread, then refreshes the
     *  screen. Guarded so only one runs at a time.
     *  Routed through viewModelScope (via the VM helper) so the
     *  op SURVIVES the user backing out mid-"working" — a screen-scoped launch was
     *  cancelled on dispose, leaving add/remove/transfer-admin roster fan-outs unsent
     *  (a group whose membership diverged silently). */
    fun runMembershipOp(op: () -> Unit) {
        if (working) return
        working = true
        viewModel.runGroupOpInBackground(op = op) {
            working = false
            refreshKey++
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .semantics { testTagsAsResourceId = BuildConfig.DEBUG }
            .testTag("group_info_view")
            .background(RunBlack)
            // Drawn over the group conversation (MainActivity): a touch on an empty part of this
            // screen must not reach the conversation underneath.
            .pointerInput(Unit) { }
            .navigationBarsPadding()
    ) {
        // Header bar.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(RunSurface)
                .statusBarsPadding()
                .padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = backArrowGlyph(),  // RTL-aware: "←" LTR / "→" RTL
                fontSize = 22.sp,
                color = RunGrey,
                modifier = Modifier
                    .clickable(onClick = onBack)
                    .padding(8.dp)
                    .testTag("group_info_back")
            )
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = group.name,
                    style = MaterialTheme.typography.titleMedium,
                    color = RunWhite,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.testTag("group_info_title")
                )
                Text(
                    // No roster yet (invited to a relay group, not added so far): no count, never "0 members".
                    text = if (shownMembers.isEmpty()) "" else pluralStringResource(R.plurals.group_info_members, shownMembers.size, shownMembers.size) +
                        if (group.isAdmin) " · " + stringResource(R.string.group_info_admin_suffix) else "",
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                    color = RunGrey,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        // DEBUG-only e2e hook (helpers/V3Contract.ts): 1 dp transparent ink. Not composed in release.
        val debugV3Text = debugV3State
        if (BuildConfig.DEBUG && debugV3Text != null) {
            HiddenDeliveryStatus(debugV3Text, "debug_v3_group_state")
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .testTag("group_info_member_list")
        ) {
            val pendingTo = handoffPending
            // The successor named while it is listed; else the neutral "admin change not finished".
            val handoffLine = if (relay) groupHandoffStatusLine(group.isAdmin, handoffOpen, pendingTo != null) else GroupHandoffStatusLine.HIDDEN
            if (handoffLine != GroupHandoffStatusLine.HIDDEN) {
                item(key = "handoff_pending") {
                    Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp)) {
                        Text(
                            text = if (pendingTo != null && handoffLine == GroupHandoffStatusLine.NAMED) stringResource(
                                R.string.v3_group_handoff_pending,
                                String(Character.toChars(0x2068)) + pendingTo.name + String(Character.toChars(0x2069)),
                            ) else stringResource(R.string.group_info_transfer_pending_title),
                            style = MaterialTheme.typography.titleMedium,
                            color = RunWhite,
                            modifier = Modifier.testTag("group_handoff_pending"),
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.v3_group_handoff_frozen),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                            color = RunGrey,
                            modifier = Modifier.testTag("group_handoff_frozen_reason"),
                        )
                        Spacer(Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(RunSurface)
                                .alpha(if (working) 0.4f else 1f)
                                .clickable(enabled = !working) { showCancelHandoff = true }
                                .padding(vertical = 14.dp)
                                .testTag("group_handoff_cancel"),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(stringResource(R.string.v3_group_handoff_cancel), color = RunWhite, style = MaterialTheme.typography.titleMedium)
                        }
                        if (handoffTooLate) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = stringResource(R.string.v3_group_handoff_cancel_too_late),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                                modifier = Modifier.testTag("group_handoff_cancel_result"),
                            )
                        }
                    }
                }
            }
            if (group.isAdmin) {
                item(key = "add_member") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .alpha(if (working || membershipFrozen) 0.4f else 1f)
                            .clickable(enabled = !working && !membershipFrozen) { showAddPicker = true }
                            .padding(horizontal = 20.dp, vertical = 14.dp)
                            .testTag("add_group_member_button"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(RunSurfaceAlt),
                            contentAlignment = Alignment.Center
                        ) {
                            Text("+", color = RunWhite, fontSize = 20.sp)
                        }
                        Spacer(Modifier.width(14.dp))
                        Text(
                            text = stringResource(R.string.group_info_add_member),
                            style = MaterialTheme.typography.titleMedium,
                            color = RunWhite,
                        )
                    }
                }
            }
            val keys = keyStatus
            if (relay && group.isAdmin && keys != null) {
                item(key = "renew_keys") {
                    Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp)) {
                        Text(
                            text = stringResource(R.string.group_keys_title),
                            style = MaterialTheme.typography.titleMedium,
                            color = RunWhite,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.group_keys_explain),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                            color = RunGrey,
                        )
                        Spacer(Modifier.height(10.dp))
                        val canRenew = !renewing && !working
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(RunSurface)
                                .alpha(if (canRenew) 1f else 0.4f)
                                .clickable(enabled = canRenew) {
                                    renewing = true
                                    viewModel.runGroupOpInBackground(
                                        op = { viewModel.groupManager?.renewRelayGroupMemberKeys(groupId) },
                                    ) { r ->
                                        renewing = false
                                        renewResultRes = when (r) {
                                            GroupV2OpResult.OK, GroupV2OpResult.PENDING -> R.string.group_keys_asked
                                            GroupV2OpResult.ALREADY -> R.string.group_keys_recent
                                            GroupV2OpResult.NOT_FOUND -> R.string.group_keys_nobody
                                            else -> R.string.group_keys_failed
                                        }
                                        refreshKey++
                                    }
                                }
                                .padding(vertical = 14.dp)
                                .testTag("group_renew_keys"),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(stringResource(R.string.group_keys_renew), color = RunWhite, style = MaterialTheme.typography.titleMedium)
                        }
                        renewResultRes?.let { res ->
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = stringResource(res),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                                modifier = Modifier.testTag("group_renew_keys_result"),
                            )
                        }
                        if (keys.adminKeyNotCovered) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = stringResource(R.string.group_keys_admin_note),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                            )
                        }
                    }
                }
            }
            items(shownMembers, key = { it.memberId }) { member ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(
                            // Only the admin gets member actions, and never on
                            // their own row (leave is the affordance for that).
                            enabled = group.isAdmin && !member.isSelf && !working && !membershipFrozen
                        ) { memberAction = member }
                        .padding(horizontal = 20.dp, vertical = 12.dp)
                        .testTag("group_member_info_row_${member.memberId}"),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    // Relay group: the member's stable key (never the contact id, which only
                    // some members have on this phone).
                    val seed = if (relay) member.memberId else member.contactId ?: member.memberId
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(
                                if (member.resolved)
                                    avatarColor(seed)
                                else RunSurfaceAlt
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (member.resolved)
                                (member.alias.firstOrNull()?.uppercaseChar() ?: '?').toString()
                            else "?",
                            color = RunWhite,
                            fontSize = 16.sp
                        )
                    }
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = member.alias,
                                style = MaterialTheme.typography.titleMedium,
                                color = if (member.resolved) RunWhite else RunGrey,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                            if (member.youTag) {
                                Text(
                                    text = " · $youLabel",
                                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                    color = RunGrey,
                                    maxLines = 1,
                                )
                            }
                        }
                        val keyState = if (relay && group.isAdmin && !member.isSelf) {
                            keys?.members?.firstOrNull { it.memberId == member.memberId }
                        } else null
                        val keyLine = when (keyState?.state) {
                            GroupV2KeyRenewalState.RENEWED ->
                                stringResource(R.string.group_key_renewed, DateFormat.getMediumDateFormat(context).format(Date(keyState.sinceMs)))
                            GroupV2KeyRenewalState.WAITING -> stringResource(R.string.group_key_waiting)
                            GroupV2KeyRenewalState.CANNOT -> stringResource(R.string.group_key_cannot)
                            GroupV2KeyRenewalState.CONFLICT -> stringResource(R.string.group_key_conflict)
                            else -> null
                        }
                        if (keyLine != null) {
                            Text(
                                text = keyLine,
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = if (keyState?.state == GroupV2KeyRenewalState.CONFLICT) RunError else RunGrey,
                                // One id per state (renewed / waiting / cannot / conflict): a device
                                // test tells them apart without reading a translated text.
                                modifier = Modifier.testTag("group_member_key_status_" + (keyState?.state?.name?.lowercase() ?: "none")),
                            )
                        }
                        if (!member.resolved) {
                            Text(
                                text = stringResource(R.string.group_info_no_verified_pairing),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                            )
                        } else if (member.mnemonic.isNotEmpty()) {
                            // The user's own private memory of who this member
                            // is — vault-local, never sent anywhere; shown here
                            // because aliases are pseudonyms and a group is
                            // exactly where you need to remember who's who.
                            Text(
                                text = member.mnemonic,
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                                overflow = TextOverflow.Ellipsis,
                                maxLines = 2,
                                modifier = Modifier.testTag("group_member_mnemonic_${member.memberId}"),
                            )
                        }
                    }
                    if (member.isAdmin) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(RunSurface)
                                .padding(horizontal = 10.dp, vertical = 4.dp)
                                .testTag("group_admin_badge_${member.memberId}"),
                        ) {
                            Text(
                                text = stringResource(R.string.group_info_admin_badge),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunWhite,
                            )
                        }
                    }
                }
            }
            // G-01: members whose removal is under way: still reached by other members' texts until the
            // roster without them is installed, so they are shown (dimmed, no actions), not hidden.
            if (relay && group.isAdmin) {
                items(relayRemoving.size, key = { "removing_" + relayRemoving[it].memberId }) { idx ->
                    val removing = relayRemoving[idx]
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 12.dp)
                            .testTag("group_member_removing_$idx"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(RunSurfaceAlt),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = (removing.alias.firstOrNull()?.uppercaseChar() ?: '?').toString(),
                                color = RunGrey,
                                fontSize = 16.sp
                            )
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = removing.alias,
                                style = MaterialTheme.typography.titleMedium,
                                color = RunGrey,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = stringResource(R.string.group_info_member_being_removed),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                            )
                        }
                    }
                }
            }
            // Relay group, admin only: invited contacts who are not members yet. Dimmed: they
            // are not in the group, and nothing sent to it reaches them. A tap offers to
            // withdraw the invitation.
            if (relay && group.isAdmin) {
                items(relayInvited, key = { "invited_" + it.contactId }) { invited ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !working) { withdrawTarget = invited }
                            .padding(horizontal = 20.dp, vertical = 12.dp)
                            .testTag("group_invited_row_${invited.contactId}"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(RunSurfaceAlt),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = (invited.alias.firstOrNull()?.uppercaseChar() ?: '?').toString(),
                                color = RunGrey,
                                fontSize = 16.sp
                            )
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = invited.alias,
                                style = MaterialTheme.typography.titleMedium,
                                color = RunGrey,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = stringResource(R.string.group_info_invited),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                                modifier = Modifier.testTag("group_invited_label_${invited.contactId}"),
                            )
                        }
                    }
                }
            }
            // Rún 3.0 (spec 4 rule 6), relay group, admin only: a member left out of the roster's
            // wraps (no usable chain) or lost by the relay, linked to a contact. "Invite again" is an
            // ordinary invite over the 1:1 channel (addMember); it replaces the row with an invited
            // one. Off while a hand-off is open (frozen). iOS sibling: GroupViews.swift inviteAgainRow.
            if (relay && group.isAdmin) {
                items(relayInviteAgain, key = { "again_" + (it.contactId ?: it.memberId) }) { lost ->
                    val cid = lost.contactId ?: return@items
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 12.dp)
                            .testTag("group_lost_member_row_$cid"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(RunSurfaceAlt),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = (lost.alias.firstOrNull()?.uppercaseChar() ?: '?').toString(),
                                color = RunGrey,
                                fontSize = 16.sp
                            )
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = lost.alias,
                                style = MaterialTheme.typography.titleMedium,
                                color = RunGrey,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = stringResource(R.string.v3_group_invite_again_note),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        val canInvite = !working && !membershipFrozen
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(RunSurface)
                                .alpha(if (canInvite) 1f else 0.4f)
                                .clickable(enabled = canInvite) {
                                    runMembershipOp { viewModel.groupManager?.addMember(groupId, cid) }
                                }
                                .padding(horizontal = 12.dp, vertical = 8.dp)
                                .testTag("group_invite_again_$cid"),
                        ) {
                            Text(
                                text = stringResource(R.string.v3_group_invite_again),
                                style = MaterialTheme.typography.bodySmall,
                                color = RunWhite,
                            )
                        }
                    }
                }
            }
        }

        // Leave button.
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(RunSurface)
                // Spec 13.6: while a hand-off is open a leave is refused (it needs that hand-off).
                .alpha(if (membershipFrozen) 0.4f else 1f)
                .clickable(enabled = !working && !membershipFrozen) {
                    // An admin must hand the role to a chosen member before
                    // leaving (else nobody can ever change the member list). Force
                    // the choice when a successor is reachable; otherwise fall
                    // back to the plain confirm.
                    // Relay group whose member list has not arrived yet: the choice is made
                    // when it has (below). Decided on an empty list, an admin got the plain
                    // confirm, the leave was refused (hand the role over first) and the screen
                    // closed as if the group had been left.
                    if (relay && !relayLoaded) leaveAsked = true
                    else {
                        val eligible = shownMembers.any { !it.isSelf && it.resolved }
                        if (group.isAdmin && eligible) showChooseAdmin = true
                        else showLeaveConfirm = true
                    }
                }
                .padding(vertical = 14.dp)
                .testTag("group_info_leave_button"),
            contentAlignment = Alignment.Center
        ) {
            Text(stringResource(R.string.group_info_leave_group), color = RuneDanger, style = MaterialTheme.typography.titleMedium)
        }
    }

    // ----- Member action dialog (admin only): remove / transfer admin -----
    memberAction?.let { target ->
        RuneScrimOverlay(
            onDismiss = { memberAction = null },
            cardModifier = Modifier.padding(48.dp),
        ) {
            Text(
                text = target.alias,
                style = MaterialTheme.typography.titleMedium,
                color = RunWhite,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 10.dp)
            )
            // Admin transfer only makes sense to a member we can reach —
            // an unresolved admin could never coordinate the group.
            if (target.resolved) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            // A group has ONE admin: this hands the role over, so
                            // confirm first (iOS sibling: GroupViews.swift makeAdminTarget).
                            makeAdminTarget = target
                            memberAction = null
                        }
                        .padding(horizontal = 24.dp, vertical = 14.dp)
                        .testTag("member_action_make_admin")
                ) {
                    Text(stringResource(R.string.group_info_make_admin), color = RunWhite)
                }
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .clickable {
                        // Removing is irreversible without a re-invite: confirm first.
                        removeTarget = target
                        memberAction = null
                    }
                    .padding(horizontal = 24.dp, vertical = 14.dp)
                    .testTag("member_action_remove")
            ) {
                Text(stringResource(R.string.group_info_remove_from_group), color = RuneDanger)
            }
        }
    }

    // ----- Add-member picker (admin only) -----
    if (showAddPicker) {
        RuneScrimOverlay(
            onDismiss = { showAddPicker = false },
        ) {
            Text(
                text = stringResource(R.string.group_info_add_member),
                style = MaterialTheme.typography.titleMedium,
                color = RunWhite,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 10.dp)
            )
            Text(
                text = stringResource(
                    if (relay) R.string.group_info_add_member_precondition_relay
                    else R.string.group_info_add_member_precondition
                ),
                style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp),
                color = RunGrey,
                modifier = Modifier.padding(horizontal = 24.dp)
            )
            Spacer(Modifier.height(6.dp))
            if (addCandidates.isEmpty()) {
                Text(
                    text = stringResource(R.string.group_info_add_member_empty),
                    style = MaterialTheme.typography.bodyLarge,
                    color = RunGrey,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .padding(24.dp)
                        .testTag("add_member_empty_state")
                )
            } else {
                LazyColumn {
                    items(addCandidates, key = { it.contactId }) { contact ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    val cid = contact.contactId
                                    showAddPicker = false
                                    runMembershipOp { viewModel.groupManager?.addMember(groupId, cid) }
                                }
                                .padding(horizontal = 24.dp, vertical = 12.dp)
                                .testTag("add_member_row_${contact.contactId}"),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = contact.alias,
                                style = MaterialTheme.typography.titleMedium,
                                color = RunWhite,
                            )
                        }
                    }
                }
            }
        }
    }

    // ----- Make-admin confirmation (the role is TRANSFERRED, not shared) -----
    makeAdminTarget?.let { target ->
        RuneScrimOverlay(
            onDismiss = { makeAdminTarget = null },
            testTag = "make_admin_alert",
        ) {
            RuneCardBody {
                RuneDialogTitle(stringResource(
                    R.string.group_info_make_admin_confirm_title,
                    String(Character.toChars(0x2068)) + target.alias + String(Character.toChars(0x2069))))
                RuneDialogMessage(stringResource(R.string.group_info_make_admin_confirm_body))
            }
            RuneActionRow(listOf(
                runeSecondary(stringResource(R.string.common_cancel), testTag = "make_admin_cancel") {
                    makeAdminTarget = null
                },
                RuneDialogAction(
                    label = stringResource(R.string.group_info_make_admin),
                    testTag = "make_admin_confirm",
                    onClick = {
                        val id = target.memberId
                        makeAdminTarget = null
                        if (relay) {
                            // Relay group: PENDING = the hand-over is open and being driven (the
                            // status line and its cancel action show after the refresh): no
                            // dialog. Anything but done/pending failed — say so instead of
                            // "nothing changed".
                            if (!working) {
                                working = true
                                viewModel.runGroupOpInBackground(op = { viewModel.groupManager?.transferAdminOutcome(groupId, id) }) { r ->
                                    working = false
                                    if (r != GroupAdminTransferOutcome.DONE && r != GroupAdminTransferOutcome.PENDING) transferFailed = true
                                    refreshKey++
                                }
                            }
                        } else {
                            runMembershipOp { viewModel.groupManager?.transferAdmin(groupId, id) }
                        }
                    },
                ),
            ))
        }
    }

    // ----- Remove-member confirmation (nothing is sent until confirmed) -----
    removeTarget?.let { target ->
        RuneScrimOverlay(
            onDismiss = { removeTarget = null },
            testTag = "group_remove_member_alert",
        ) {
            RuneCardBody {
                RuneDialogTitle(stringResource(
                    R.string.group_info_remove_confirm_title,
                    String(Character.toChars(0x2068)) + target.alias + String(Character.toChars(0x2069))))
                RuneDialogMessage(stringResource(R.string.group_info_remove_confirm_body))
            }
            // Destructive LAST (safety rule, RuneDialog.kt).
            RuneActionRow(listOf(
                runeSecondary(stringResource(R.string.common_cancel), testTag = "group_remove_member_cancel") {
                    removeTarget = null
                },
                RuneDialogAction(
                    label = stringResource(R.string.group_info_remove_confirm_action),
                    color = RuneDanger,
                    testTag = "group_remove_member_confirm",
                    onClick = {
                        val id = target.memberId
                        removeTarget = null
                        runMembershipOp { viewModel.groupManager?.removeMember(groupId, id) }
                    },
                ),
            ))
        }
    }

    // ----- Withdraw-invite confirmation (nothing is sent until confirmed) -----
    withdrawTarget?.let { target ->
        RuneScrimOverlay(
            onDismiss = { withdrawTarget = null },
            testTag = "group_withdraw_invite_alert",
        ) {
            RuneCardBody {
                RuneDialogTitle(stringResource(
                    R.string.group_info_withdraw_confirm_title,
                    String(Character.toChars(0x2068)) + target.alias + String(Character.toChars(0x2069))))
                RuneDialogMessage(stringResource(R.string.group_info_withdraw_confirm_body))
            }
            // Destructive LAST (safety rule, RuneDialog.kt).
            RuneActionRow(listOf(
                runeSecondary(stringResource(R.string.common_cancel), testTag = "group_withdraw_invite_cancel") {
                    withdrawTarget = null
                },
                RuneDialogAction(
                    label = stringResource(R.string.group_info_withdraw_confirm_action),
                    color = RuneDanger,
                    testTag = "group_withdraw_invite_confirm",
                    onClick = {
                        val cid = target.contactId
                        withdrawTarget = null
                        runMembershipOp { viewModel.groupManager?.withdrawRelayGroupInvite(groupId, cid) }
                    },
                ),
            ))
        }
    }

    // ----- Leave confirmation -----
    if (showLeaveConfirm) {
        RuneScrimOverlay(
            onDismiss = { showLeaveConfirm = false },
            testTag = "group_info_leave_alert",
        ) {
            RuneCardBody {
                RuneDialogTitle(stringResource(R.string.group_info_leave_confirm_title_android, group.name))
                // Unread warning + kept note on every OLD-style leave path (see ContactListScreen);
                // both are false for a relay group (posts stay shown, nothing is kept), so omitted.
                RuneDialogMessage(
                    (if (group.isAdmin)
                        stringResource(R.string.group_info_leave_confirm_admin_message)
                    else
                        stringResource(R.string.group_info_leave_confirm_message))
                        + (if (relay) "" else
                            "\n\n" + stringResource(R.string.group_info_leave_unread_warning)
                                + "\n\n" + stringResource(R.string.group_info_leave_kept_note))
                )
            }
            // Destructive LAST (safety rule, RuneDialog.kt).
            RuneActionRow(listOf(
                runeSecondary(stringResource(R.string.common_cancel)) { showLeaveConfirm = false },
                RuneDialogAction(
                    label = stringResource(R.string.group_info_leave_confirm_action),
                    color = RuneDanger,
                    testTag = "group_info_leave_confirm",
                    onClick = {
                        showLeaveConfirm = false
                        if (!working) {
                            working = true
                            // Navigate back as soon as the LOCAL delete
                            // lands — the leave notices continue on the
                            // ViewModel scope, which survives this
                            // screen's disposal (a screen-scoped launch
                            // here would cancel them mid-fan-out).
                            viewModel.leaveGroupInBackground(groupId) {
                                working = false
                                // The callback also comes when nothing was left (a relay group's
                                // admin who must hand the role over first, a write that failed):
                                // then the group is still here and this screen stays.
                                val gm = viewModel.groupManager
                                val stillHere = try {
                                    gm != null && gm.isRelayGroup(groupId) && !gm.isRelayGroupLeaving(groupId)
                                } catch (_: Exception) { false }
                                if (stillHere) refreshKey++ else onLeft()
                            }
                        }
                    },
                ),
            ))
        }
    }

    // ----- Admin handoff on leave: choose the successor -----
    if (showChooseAdmin) {
        RuneScrimOverlay(
            onDismiss = { showChooseAdmin = false },
            testTag = "choose_admin_dialog",
        ) {
            RuneCardBody {
            Text(
                text = stringResource(R.string.group_info_choose_admin_title),
                style = MaterialTheme.typography.titleMedium,
                color = RunWhite,
            )
            // Tapping a member below hands over AND leaves at once (no further
            // confirm), so this sheet carries the kept-record note of every leave path.
            Text(
                text = stringResource(R.string.group_info_choose_admin_subtitle_android)
                    + (if (relay) "" else "\n\n" + stringResource(R.string.group_info_leave_kept_note)),
                style = MaterialTheme.typography.bodySmall,
                color = RunGrey,
            )
            // Relay-aware roster (relay groups list their resolved names); named `members` here
            // because AdminHandoffLeaveGateSourceTest pins this exact expression.
            val members = shownMembers
            members.filter { !it.isSelf && it.resolved }.forEach { member ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(enabled = !working) {
                            showChooseAdmin = false
                            if (working) return@clickable
                            working = true
                            // Re-read the member list AT TAP TIME —
                            // `members` above is only re-derived when
                            // `refreshKey` changes, so a background-poll
                            // KIND_LEAVE for exactly this member while the
                            // sheet was open would otherwise go unnoticed
                            // and transferAdmin would be attempted (and
                            // fail) anyway.
                            val stillMember = vault.getGroupMembers(groupId)
                                .any { it.memberId == member.memberId }
                            if (!stillMember) {
                                working = false
                                transferFailed = true
                                refreshKey++
                                return@clickable
                            }
                            viewModel.transferAdminThenLeaveInBackground(
                                groupId,
                                member.memberId,
                                onLocalDelete = {
                                    working = false
                                    onLeft()
                                },
                                onTransferFailed = {
                                    working = false
                                    transferFailed = true
                                    refreshKey++
                                },
                            )
                        }
                        .padding(vertical = 10.dp)
                        .testTag("choose_admin_row_${member.memberId}"),
                ) {
                    Column {
                        Text(member.alias, color = RunWhite, style = MaterialTheme.typography.bodyLarge)
                        if (member.mnemonic.isNotEmpty()) {
                            Text(
                                text = member.mnemonic,
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = RunGrey,
                                modifier = Modifier.testTag("choose_admin_mnemonic_${member.memberId}"),
                            )
                        }
                    }
                }
            }
            }
        }
    }

    // ----- Rún 3.0 (spec 13.6): cancel the open hand-off (the outgoing admin). Confirmed first;
    // OK brings the admin controls back, RETRY_LATER = its roster already goes through.
    // iOS sibling: GroupViews.swift showCancelHandoff. -----
    if (showCancelHandoff) {
        RuneScrimOverlay(
            onDismiss = { showCancelHandoff = false },
            testTag = "group_handoff_cancel_alert",
        ) {
            RuneCardBody {
                RuneDialogTitle(stringResource(R.string.v3_group_handoff_cancel_title))
                RuneDialogMessage(stringResource(R.string.v3_group_handoff_cancel_message))
            }
            RuneActionRow(listOf(
                runeSecondary(stringResource(R.string.v3_group_handoff_keep), testTag = "group_handoff_cancel_dismiss") {
                    showCancelHandoff = false
                },
                RuneDialogAction(
                    label = stringResource(R.string.v3_group_handoff_cancel),
                    testTag = "group_handoff_cancel_confirm",
                    onClick = {
                        showCancelHandoff = false
                        if (!working) {
                            working = true
                            viewModel.runGroupOpInBackground(op = { viewModel.groupManager?.cancelRelayGroupAdminHandoff(groupId) }) { r ->
                                working = false
                                handoffTooLate = r == GroupV2OpResult.RETRY_LATER
                                refreshKey++
                            }
                        }
                    },
                ),
            ))
        }
    }

    // ----- Admin handoff failed: transferAdmin returned false, so we did NOT
    // leave (fail-closed — see transferAdminThenLeaveInBackground). Mirrors
    // iOS's `transferFailed` RuneDialog in GroupViews.swift. -----
    if (transferFailed) {
        RuneDialog(
            onDismissRequest = { transferFailed = false },
            title = stringResource(if (relay) R.string.group_info_transfer_pending_title else R.string.group_info_transfer_failed_title),
            message = stringResource(if (relay) R.string.group_info_transfer_pending_message else R.string.group_info_transfer_failed_message),
            actions = listOf(
                RuneDialogAction(
                    label = stringResource(R.string.common_ok),
                    onClick = { transferFailed = false },
                ),
            ),
            testTag = "group_transfer_failed_dialog",
        )
    }
}
