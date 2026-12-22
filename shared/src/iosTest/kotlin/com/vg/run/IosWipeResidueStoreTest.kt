@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.vg.run

import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.Foundation.NSUserDefaults
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * Stage 2, G2: the iOS residue adapter on the real Foundation APIs — a directory and
 * a file are deleted AND read back; an unresolvable path is UNRESOLVED, never done;
 * the UserDefaults sweep reads every key back and writes nothing when nothing was
 * there. Uses throwaway paths and keys only (never a real app key).
 */
class IosWipeResidueStoreTest {

    private val fm = NSFileManager.defaultManager
    private lateinit var dir: String
    private lateinit var keys: List<String>

    @BeforeTest
    fun setUp() {
        dir = NSTemporaryDirectory() + "g2-" + NSUUID().UUIDString
        fm.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = null, error = null)
        keys = listOf("g2-test-" + NSUUID().UUIDString, "g2-test-" + NSUUID().UUIDString)
    }

    @AfterTest
    fun tearDown() {
        fm.removeItemAtPath(dir, null)
        val d = NSUserDefaults.standardUserDefaults
        keys.forEach { d.removeObjectForKey(it) }
    }

    @Test
    fun aDirectoryWithContents_isDeletedAndReadBack_thenAbsent() {
        val tor = "$dir/tor"
        fm.createDirectoryAtPath(tor, withIntermediateDirectories = true, attributes = null, error = null)
        fm.createFileAtPath("$tor/state", contents = null, attributes = null)
        assertEquals(EraseOutcome.DELETED, iosDeletePathChecked(tor).outcome)
        assertEquals(false, iosPathPresence(tor))
        assertEquals(EraseOutcome.ALREADY_ABSENT, iosDeletePathChecked(tor).outcome)
    }

    @Test
    fun aFile_isDeletedAndReadBack() {
        val f = "$dir/wipediag.txt"
        fm.createFileAtPath(f, contents = null, attributes = null)
        assertEquals(EraseOutcome.DELETED, iosDeletePathChecked(f).outcome)
        assertEquals(false, iosPathPresence(f))
    }

    @Test
    fun anUnresolvablePath_isUnresolved() {
        val r = iosDeletePathChecked(null)
        assertEquals(EraseOutcome.UNRESOLVED, r.outcome)
        assertEquals(EraseResult.STATUS_DIR_UNRESOLVED, r.status)
    }

    @Test
    fun theUserDefaultsSweep_removesAndReadsBack_andIsIdempotent() {
        val d = NSUserDefaults.standardUserDefaults
        d.setObject("x", forKey = keys[0])
        assertEquals(EraseOutcome.DELETED, iosSweepUserDefaultsChecked(keys).outcome)
        assertNull(d.objectForKey(keys[0]))
        assertNull(d.objectForKey(keys[1]))
        assertEquals(EraseOutcome.ALREADY_ABSENT, iosSweepUserDefaultsChecked(keys).outcome)
    }

    @Test
    fun theStore_routesEachItem() {
        val tor = "$dir/tor"
        val diag = "$dir/wipediag.txt"
        fm.createDirectoryAtPath(tor, withIntermediateDirectories = true, attributes = null, error = null)
        fm.createFileAtPath(diag, contents = null, attributes = null)
        val store = IosWipeResidueStore(keys, protectedData = { true }, torDir = { tor }, diagFile = { diag })
        val r = WipeResidueEraser.run(store, WipeResidueEraser.ALL, passes = 1)
        assertEquals(EraseOutcome.ALREADY_ABSENT, r.results.getValue(WipeResidueItem.USER_DEFAULTS).outcome)
        assertEquals(EraseOutcome.DELETED, r.results.getValue(WipeResidueItem.TOR_DIR).outcome)
        assertEquals(EraseOutcome.DELETED, r.results.getValue(WipeResidueItem.DIAG_FILE).outcome)
    }
}
