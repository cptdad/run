package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The contact-list headings (ListHeadings, docs/plan-contact-list-headings-2026-12-06.md):
// the codec, every pure operation, every bound, damaged documents, the "a contact can
// never be hidden" property, and the vault-level paths (delete, leave, Pair again, move).
// ---------------------------------------------------------------------------
class ListHeadingsTest {

    private val c1 = "11111111-1111-4111-8111-111111111111"
    private val c2 = "22222222-2222-4222-8222-222222222222"
    private val c3 = "33333333-3333-4333-8333-333333333333"
    private val g1 = "GgGgGgGgGgGgGgGgGgGgGgGgGgGgGgGg"

    private fun one(vararg members: String, folded: Boolean = false, name: String = "Asgard", id: String = "hAAAAAAAAAAAAAAA") =
        ListHeadingsState(listOf(ListHeading(id, name, folded, members.toList())))

    // --- codec --------------------------------------------------------------------------

    @Test
    fun codec_roundTrips_andWritesTheDocumentedShape() {
        val s = ListHeadingsState(listOf(
            ListHeading("hAAAAAAAAAAAAAAA", "Asgard", false, listOf(c1, g1)),
            ListHeading("hBBBBBBBBBBBBBBB", "Midgard", true, listOf(c2)),
        ))
        val raw = ListHeadings.encode(s)
        assertEquals(
            "{\"v\":1,\"h\":[{\"id\":\"hAAAAAAAAAAAAAAA\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\",\"$g1\"]}," +
                "{\"id\":\"hBBBBBBBBBBBBBBB\",\"n\":\"Midgard\",\"f\":1,\"m\":[\"$c2\"]}]}",
            raw,
        )
        val back = ListHeadings.decode(raw)!!
        assertEquals(ListHeadings.encode(back), raw)
        assertEquals(listOf("Asgard", "Midgard"), back.headings.map { it.name })
        assertEquals(listOf(false, true), back.headings.map { it.folded })
        assertEquals(listOf(c1, g1), back.headings[0].memberIds)
        assertEquals("{\"v\":1,\"h\":[]}", ListHeadings.encode(ListHeadingsState.EMPTY))
        assertTrue(ListHeadings.decode("{\"v\":1,\"h\":[]}")!!.isEmpty)
        // Whitespace between tokens is fine; key order is free.
        assertEquals(1, ListHeadings.decode(" { \"h\" : [ { \"m\":[ \"$c1\" ], \"f\":1, \"n\":\"Gimle\", \"id\":\"x-_9\" } ] , \"v\":1 } ")!!.headings.size)
    }

    @Test
    fun damagedDocuments_readAsNoHeadings() {
        val bad = listOf(
            "", "{", "[]", "null", "\"x\"", "1",
            "{\"v\":1}", "{\"h\":[]}", "{\"v\":2,\"h\":[]}", "{\"v\":0,\"h\":[]}", "{\"v\":\"1\",\"h\":[]}",
            "{\"v\":1,\"h\":[]", "{\"v\":1,\"h\":[]}x", "{\"v\":1,\"h\":{}}", "{\"v\":1,\"h\":[],\"x\":1}",
            "{\"v\":1,\"v\":1,\"h\":[]}", "{\"v\":1.0,\"h\":[]}", "{\"v\":01,\"h\":[]}", "{\"v\":-1,\"h\":[]}",
            "{\"v\":true,\"h\":[]}",
            // heading of the wrong shape
            "{\"v\":1,\"h\":[1]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[],\"x\":0}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":2,\"m\":[]}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":\"0\",\"m\":[]}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":\"$c1\"}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[1]}]}",
            "{\"v\":1,\"h\":[{\"id\":1,\"n\":\"Asgard\",\"f\":0,\"m\":[]}]}",
            // escapes and control characters are never written, so they are damage
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"As\\u0067ard\",\"f\":0,\"m\":[]}]}",
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"As\tgard\",\"f\":0,\"m\":[]}]}",
            // nesting deeper than the document has
            "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[[[\"x\"]]]}]}",
            "[".repeat(10_000),
        )
        for (raw in bad) {
            assertNull(ListHeadings.decode(raw), "must be damaged: <${raw.take(80)}>")
            val v = InMemoryVault()
            v.putMeta(ListHeadings.META_KEY, raw)
            assertTrue(ListHeadings.read(v).isEmpty, "read falls back to no headings")
            assertEquals(raw, v.getMeta(ListHeadings.META_KEY), "the damaged value is left alone by a read")
        }
        // Truncations of a good document are all damaged (or, at most, still well-formed).
        val good = ListHeadings.encode(ListHeadingsState(listOf(
            ListHeading("hAAAAAAAAAAAAAAA", "Asgard", true, listOf(c1, c2)),
            ListHeading("hBBBBBBBBBBBBBBB", "Gimle", false, listOf(g1)),
        )))
        for (n in 0 until good.length) assertNull(ListHeadings.decode(good.substring(0, n)), "truncated at $n")
    }

    @Test
    fun damagedEntries_areDroppedOneByOne_andNobodyIsHidden() {
        // An id under two headings stays under the first.
        val dup = "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\",\"$c1\"]}," +
            "{\"id\":\"b\",\"n\":\"Gimle\",\"f\":0,\"m\":[\"$c1\",\"$c2\"]}]}"
        val s = ListHeadings.decode(dup)!!
        assertEquals(listOf(c1), s.heading("a")!!.memberIds)
        assertEquals(listOf(c2), s.heading("b")!!.memberIds)
        // A repeated heading id: the later heading goes, its members are loose.
        val dupId = "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}," +
            "{\"id\":\"a\",\"n\":\"Gimle\",\"f\":0,\"m\":[\"$c2\"]}]}"
        val d = ListHeadings.decode(dupId)!!
        assertEquals(1, d.headings.size)
        assertNull(d.headingOf(c2))
        // Two headings with the same name are both kept (nobody loses a place); a new name is free.
        val dupName = "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}," +
            "{\"id\":\"b\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c2\"]}]}"
        val n = ListHeadings.decode(dupName)!!
        assertEquals(2, n.headings.size)
        val renamed = n.withNewName("b")!!
        assertEquals(2, renamed.takenNames().toSet().size)
        // A malformed heading id or name drops that heading; a malformed member id is skipped.
        val badBits = "{\"v\":1,\"h\":[{\"id\":\"a b\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}," +
            "{\"id\":\"c\",\"n\":\"Odin 2\",\"f\":0,\"m\":[\"$c2\"]}," +
            "{\"id\":\"d\",\"n\":\"Gimle\",\"f\":0,\"m\":[\"bad id\",\"${"x".repeat(65)}\",\"\",\"$c3\"]}]}"
        val b = ListHeadings.decode(badBits)!!
        assertEquals(listOf("d"), b.headings.map { it.headingId })
        assertEquals(listOf(c3), b.heading("d")!!.memberIds)
        val layout = b.layout(listOf(c1, c2, c3))
        assertEquals(listOf(c1, c2), layout.looseIds)
        // A member freed from a dropped heading may be claimed by a later one.
        val claimed = "{\"v\":1,\"h\":[{\"id\":\"a b\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}," +
            "{\"id\":\"e\",\"n\":\"Gimle\",\"f\":0,\"m\":[\"$c1\"]}]}"
        assertEquals("e", ListHeadings.decode(claimed)!!.headingOf(c1))
    }

    // --- bounds -------------------------------------------------------------------------

    @Test
    fun everyBound_isEnforcedOnRead() {
        fun doc(headings: Int, perHeading: Int): String {
            val names = ContactAliasGenerator.PLACES
            return "{\"v\":1,\"h\":[" + (0 until headings).joinToString(",") { h ->
                "{\"id\":\"h$h\",\"n\":\"${names[h % names.size]}\",\"f\":0,\"m\":[" +
                    (0 until perHeading).joinToString(",") { "\"m${h}x$it\"" } + "]}"
            } + "]}"
        }
        assertEquals(ListHeadings.MAX_HEADINGS, ListHeadings.decode(doc(ListHeadings.MAX_HEADINGS, 1))!!.headings.size)
        assertNull(ListHeadings.decode(doc(ListHeadings.MAX_HEADINGS + 1, 1)), "too many headings")
        assertNull(ListHeadings.decode(doc(ListHeadings.MAX_HEADINGS + 1, 0)), "too many headings, even empty ones")
        assertNotNull(ListHeadings.decode(doc(1, ListHeadings.MAX_MEMBERS_PER_HEADING)))
        assertNull(ListHeadings.decode(doc(1, ListHeadings.MAX_MEMBERS_PER_HEADING + 1)), "too many under one heading")
        assertNotNull(ListHeadings.decode(doc(2, ListHeadings.MAX_MEMBERS_TOTAL / 2)))
        assertNull(ListHeadings.decode(doc(3, ListHeadings.MAX_MEMBERS_TOTAL / 2)), "too many in total")
        assertNull(ListHeadings.decode(" ".repeat(ListHeadings.MAX_DOCUMENT_CHARS + 1)), "too long")
        // The largest document the bounds allow fits under the length bound.
        val longId = "x".repeat(ListHeadings.MAX_ID_LENGTH)
        val maxDoc = ListHeadingsState(ContactAliasGenerator.PLACES.mapIndexed { i, p ->
            ListHeading("h" + "y".repeat(20) + i.toString().padStart(2, '0'), p, true,
                when (i) {
                    // Every heading has a member; together exactly MAX_MEMBERS_TOTAL, the long ones at full length.
                    0 -> List(ListHeadings.MAX_MEMBERS_PER_HEADING) { longId.dropLast(5) + i + it.toString().padStart(4, '0') }
                    1 -> List(ListHeadings.MAX_MEMBERS_TOTAL - ListHeadings.MAX_MEMBERS_PER_HEADING - (ContactAliasGenerator.PLACES.size - 2)) {
                        longId.dropLast(5) + i + it.toString().padStart(4, '0')
                    }
                    else -> listOf(longId.dropLast(3) + i.toString().padStart(3, '0'))
                })
        })
        assertEquals(ListHeadings.MAX_HEADINGS, maxDoc.headings.size)
        val encoded = ListHeadings.encode(maxDoc)
        assertTrue(encoded.length <= ListHeadings.MAX_DOCUMENT_CHARS, "max document ${encoded.length}")
        assertEquals(encoded, ListHeadings.encode(ListHeadings.decode(encoded)!!))
        // Ids: 1..64 of A-Z a-z 0-9 - _.
        assertTrue(ListHeadings.isValidId(longId))
        assertFalse(ListHeadings.isValidId(longId + "x"))
        assertFalse(ListHeadings.isValidId(""))
        for (bad in listOf("a b", "a:b", "a\"b", "a\\b", "å", "a/b", "a.b")) assertFalse(ListHeadings.isValidId(bad), bad)
    }

    @Test
    fun everyBound_isEnforcedByTheOperations() {
        var s = ListHeadingsState.EMPTY
        repeat(ListHeadings.MAX_HEADINGS) { s = s.withNewHeading("m$it")!! }
        assertFalse(s.canMakeHeading())
        assertNull(s.withNewHeading(c1), "no heading past the bound")
        assertNull(s.withNewName(s.headings[0].headingId), "every name is taken")

        val h = "hAAAAAAAAAAAAAAA"
        var full = ListHeadingsState(listOf(ListHeading(h, "Asgard", false,
            List(ListHeadings.MAX_MEMBERS_PER_HEADING) { "m$it" })))
        assertNull(full.withMemberMoved(c1, h), "the heading is full")
        full = full.withNewHeading("p1")!!.withNewHeading("p2")!!
        val other = full.headings[1].headingId
        val third = full.headings[2].headingId
        repeat(ListHeadings.MAX_MEMBERS_TOTAL - ListHeadings.MAX_MEMBERS_PER_HEADING - 2) { full = full.withMemberMoved("n$it", other)!! }
        assertNull(full.withMemberMoved(c1, third), "the total is reached")
        assertNull(full.withNewHeading(c1), "the total is reached")
        // Moving one already under a heading is not a new member.
        assertNotNull(full.withMemberMoved("m0", third))
        // Malformed ids are refused.
        assertNull(one().withMemberMoved("a b", "hAAAAAAAAAAAAAAA"))
        assertNull(one().withNewHeading("x".repeat(65)))
    }

    // --- operations -------------------------------------------------------------------

    @Test
    fun newHeading_drawsAFreePlace_atTheEnd_foldedOut_withARandomIdThatIsNotTheName() {
        var s = ListHeadingsState.EMPTY
        val names = mutableSetOf<String>()
        repeat(ListHeadings.MAX_HEADINGS) {
            s = s.withNewHeading("m$it")!!
            val made = s.headings.last()
            assertTrue(made.name in ContactAliasGenerator.PLACES)
            assertTrue(names.add(made.name), "no name drawn twice: ${made.name}")
            assertFalse(made.folded)
            assertEquals(listOf("m$it"), made.memberIds, "made WITH its member")
            assertTrue(ListHeadings.isValidId(made.headingId))
            assertFalse(made.headingId == made.name)
        }
        assertEquals(s.headings.size, s.headings.map { it.headingId }.toSet().size, "ids are unique")
        assertEquals(ContactAliasGenerator.PLACES.toSet(), names)
        assertNull(s.withNewHeading("more"), "exhausted")
    }

    @Test
    fun newHeading_withAMember_movesItThere() {
        val a = ListHeadingsState.EMPTY.withNewHeading(c1)!!
        val first = a.headings[0].headingId
        assertEquals(first, a.headingOf(c1))
        val b = a.withNewHeading(c1)!!
        assertEquals(b.headings.last().headingId, b.headingOf(c1))
        assertFalse(first == b.headingOf(c1), "it moved to the NEW heading")
        assertNull(b.heading(first), "an id is under at most one heading, and the emptied heading goes")
        assertEquals(1, b.headings.size)
        // A heading is never made without a member.
        assertNull(ListHeadingsState.EMPTY.withNewHeading(null))
        assertNull(a.withNewHeading(null))
    }

    @Test
    fun newName_drawsAnotherFreePlace() {
        val s = ListHeadingsState.EMPTY.withNewHeading(c1)!!.withNewHeading(c2)!!
        val id = s.headings[0].headingId
        repeat(50) {
            val r = s.withNewName(id)!!
            assertTrue(r.heading(id)!!.name !in s.takenNames(), "another free place")
            assertEquals(s.headings[1].name, r.headings[1].name, "the other heading is untouched")
        }
        assertNull(s.withNewName("nope"))
    }

    @Test
    fun moveMember_toAHeading_toAnother_andToNone() {
        var s = ListHeadingsState.EMPTY.withNewHeading(c3)!!.withNewHeading(g1)!!
        val (a, b) = s.headings.map { it.headingId }
        s = s.withMemberMoved(c1, a)!!
        s = s.withMemberMoved(c2, a)!!
        assertEquals(listOf(c3, c1, c2), s.heading(a)!!.memberIds)
        assertSame(s, s.withMemberMoved(c1, a), "already there: nothing changes")
        s = s.withMemberMoved(c1, b)!!
        assertEquals(listOf(c3, c2), s.heading(a)!!.memberIds)
        assertEquals(listOf(g1, c1), s.heading(b)!!.memberIds)
        s = s.withMemberMoved(c1, null)!!
        assertNull(s.headingOf(c1))
        assertSame(s, s.withMemberMoved(c1, null), "already loose")
        assertNull(s.withMemberMoved(c1, "unknown"), "unknown heading")
        assertEquals(2, s.headings.size, "a heading that keeps a member stays")
    }

    @Test
    fun aHeadingWhoseLastMemberLeaves_isRemovedByItself() {
        val s = ListHeadingsState.EMPTY.withNewHeading(c1)!!.withNewHeading(c2)!!
        val (a, b) = s.headings.map { it.headingId }
        // Last member to "no heading".
        val toNone = s.withMemberMoved(c1, null)!!
        assertNull(toNone.heading(a)); assertEquals(listOf(b), toNone.headings.map { it.headingId })
        // Last member to another heading.
        val toOther = s.withMemberMoved(c1, b)!!
        assertNull(toOther.heading(a)); assertEquals(listOf(c2, c1), toOther.heading(b)!!.memberIds)
        // dropMember (a delete).
        val dropped = s.withoutMember(c2)!!
        assertNull(dropped.heading(b))
        // The last heading going leaves "no headings", stored as the empty document.
        val none = toNone.withoutMember(c2)!!
        assertTrue(none.isEmpty)
        assertEquals("{\"v\":1,\"h\":[]}", ListHeadings.encode(none))
        // The freed name can be drawn again.
        val freed = s.heading(a)!!.name
        assertFalse(freed in toNone.takenNames())
        var full = toNone
        var n = 0
        while (full.canMakeHeading()) full = full.withNewHeading("f${n++}")!!
        assertTrue(freed in full.takenNames(), "every name is in use again, the freed one too")
        // With every other name taken, a freed name is the only one a draw can give.
        val freedAgain = full.heading(full.headingOf("f0")!!)!!.name
        val before = full.withMemberMoved("f0", null)!!
        assertFalse(freedAgain in before.takenNames())
        assertEquals(freedAgain, before.withNewHeading("g-new")!!.headings.last().name, "the freed name is drawn again")
        // An empty heading can never be built, not even directly.
        assertTrue(ListHeadingsState(listOf(ListHeading("hX", "Asgard", false, emptyList()))).isEmpty)
    }

    @Test
    fun moveHeading_upAndDown_stopsAtTheEnds() {
        var s = ListHeadingsState.EMPTY
        repeat(3) { s = s.withNewHeading("m$it")!! }
        val (a, b, c) = s.headings.map { it.headingId }
        assertEquals(listOf(b, a, c), s.withHeadingMovedUp(b)!!.headings.map { it.headingId })
        assertEquals(listOf(a, c, b), s.withHeadingMovedDown(b)!!.headings.map { it.headingId })
        assertSame(s, s.withHeadingMovedUp(a))
        assertSame(s, s.withHeadingMovedDown(c))
        assertNull(s.withHeadingMovedUp("nope"))
        assertNull(s.withHeadingMovedDown("nope"))
    }

    @Test
    fun removeHeading_makesItsMembersLoose_andKeepsEverythingElse() {
        var s = ListHeadingsState.EMPTY.withNewHeading(c1)!!.withNewHeading(c2)!!
        val (a, b) = s.headings.map { it.headingId }
        s = s.withMemberMoved(c3, a)!!
        val r = s.withoutHeading(a)!!
        assertEquals(listOf(b), r.headings.map { it.headingId })
        assertNull(r.headingOf(c1)); assertNull(r.headingOf(c3))
        assertEquals(b, r.headingOf(c2))
        assertEquals(listOf(c1, c3), r.layout(listOf(c1, c2, c3)).looseIds)
        assertNull(s.withoutHeading("nope"))
    }

    @Test
    fun setFolded_dropMember_replaceMember() {
        var s = one(c1, c2)
        val h = s.headings[0].headingId
        s = s.withFolded(h, true)!!
        assertTrue(s.heading(h)!!.folded)
        assertSame(s, s.withFolded(h, true))
        assertNull(s.withFolded("nope", true))
        assertEquals(listOf(c2), s.withoutMember(c1)!!.heading(h)!!.memberIds)
        assertSame(s, s.withoutMember(c3), "not under a heading: nothing changes")
        // Pair again: the new id takes the old one's place, at the same position.
        val r = s.withMemberReplaced(c1, c3)!!
        assertEquals(listOf(c3, c2), r.heading(h)!!.memberIds)
        assertNull(r.headingOf(c1))
        assertTrue(r.heading(h)!!.folded, "the heading itself is untouched")
        // The new id leaves any other heading it was under.
        val two = s.withNewHeading(c3)!!
        val moved = two.withMemberReplaced(c1, c3)!!
        assertEquals(h, moved.headingOf(c3))
        assertEquals(1, moved.headings.size, "the heading the new id left was emptied: it goes")
        // Old id loose: nothing changes. Same id: nothing changes.
        assertSame(s, s.withMemberReplaced(c3, "44444444-4444-4444-8444-444444444444"))
        assertSame(s, s.withMemberReplaced(c1, c1))
        assertNull(s.withMemberReplaced(c1, "a b"))
    }

    @Test
    fun layout_keepsTheInputOrder_underEachHeading_andForTheLooseIds() {
        val s = ListHeadingsState(listOf(
            ListHeading("hA", "Asgard", true, listOf(c3, c1, "gone-contact")),
            ListHeading("hB", "Gimle", false, listOf("not-listed")),
            ListHeading("hC", "Vigrid", false, listOf(g1)),
        ))
        val input = listOf(g1, c1, c2, c3, "z-loose")
        val l = s.layout(input)
        assertEquals(listOf("hA", "hC"), l.sections.map { it.headingId }, "a heading with no listed member is not shown")
        assertEquals(3, s.headings.size, "…but it is still stored, and its name still taken")
        assertTrue("Gimle" in s.takenNames())
        assertEquals(listOf(c1, c3), l.sections[0].memberIds, "input order, not stored order; the unlisted id is not shown")
        assertTrue(l.sections[0].folded)
        assertEquals("Asgard", l.sections[0].name)
        assertEquals(listOf(g1), l.sections[1].memberIds)
        assertEquals(listOf(c2, "z-loose"), l.looseIds)
        // No headings: the flat list, unchanged.
        val flat = ListHeadingsState.EMPTY.layout(input)
        assertTrue(flat.sections.isEmpty())
        assertEquals(input, flat.looseIds)
    }

    // --- the "never hidden" property ---------------------------------------------------

    @Test
    fun noContactIsEverHidden_forAnyDocument_includingDamagedOnes() {
        val rng = Lcg(0x5EED)
        val pool = List(60) { "id$it" } + listOf(c1, c2, c3, g1)
        repeat(1500) { round ->
            val raw = randomDocument(rng, pool)
            val mutated = if (round % 3 == 0) mutate(raw, rng) else raw
            val state = ListHeadings.decode(mutated) ?: ListHeadingsState.EMPTY
            val v = InMemoryVault()
            v.putMeta(ListHeadings.META_KEY, mutated)
            val input = pool.filter { rng.next(3) != 0 }.shuffledBy(rng) + listOf(pool[rng.next(pool.size)])
            for (layout in listOf(state.layout(input), ListHeadings.layout(v, input))) {
                val shown = layout.sections.flatMap { it.memberIds } + layout.looseIds
                assertEquals(input.distinct().sorted(), shown.sorted(), "every listed id exactly once (round $round)")
                for (sec in layout.sections) {
                    assertEquals(input.distinct().filter { it in sec.memberIds }, sec.memberIds, "input order under a heading")
                }
                assertEquals(input.distinct().filter { it in layout.looseIds }, layout.looseIds, "input order for the loose ids")
            }
        }
    }

    @Test
    fun noOperation_canHideAContact() {
        val rng = Lcg(77)
        val pool = List(30) { "c$it" }
        var s = ListHeadingsState.EMPTY
        repeat(3000) {
            val ids = s.headings.map { it.headingId }
            val any = ids.getOrNull(if (ids.isEmpty()) 0 else rng.next(ids.size)) ?: "nope"
            val m = pool[rng.next(pool.size)]
            s = when (rng.next(9)) {
                0 -> s.withNewHeading(if (rng.next(2) == 0) m else null)
                1 -> s.withNewName(any)
                2 -> s.withMemberMoved(m, if (rng.next(4) == 0) null else any)
                3 -> s.withHeadingMovedUp(any)
                4 -> s.withHeadingMovedDown(any)
                5 -> if (rng.next(4) == 0) s.withoutHeading(any) else s
                6 -> s.withFolded(any, rng.next(2) == 0)
                7 -> s.withoutMember(m)
                else -> s.withMemberReplaced(m, pool[rng.next(pool.size)])
            } ?: s
            val all = s.headings.flatMap { it.memberIds }
            assertEquals(all.size, all.toSet().size, "an id is under at most one heading")
            val layout = s.layout(pool)
            assertEquals(pool.sorted(), (layout.sections.flatMap { it.memberIds } + layout.looseIds).sorted())
            assertEquals(s.headings.size, s.takenNames().toSet().size, "names stay distinct")
            assertTrue(s.headings.all { it.memberIds.isNotEmpty() }, "no operation leaves an empty heading")
            // Every state the operations make survives the codec unchanged.
            assertEquals(ListHeadings.encode(s), ListHeadings.encode(ListHeadings.decode(ListHeadings.encode(s))!!))
        }
    }

    // --- the vault ---------------------------------------------------------------------

    @Test
    fun vault_eachOperationIsOneReadModifyWrite_andReadsBack() {
        val v = vaultWith(c1, c2, c3, groups = listOf(g1))
        assertTrue(ListHeadings.read(v).isEmpty)
        val made = ListHeadings.newHeading(v, c1)!!
        val h = made.headings[0].headingId
        assertEquals(listOf(ListHeadings.META_KEY), v.metaKeys(), "exactly one key")
        assertEquals(h, ListHeadings.read(v).headingOf(c1))
        assertNotNull(ListHeadings.moveMember(v, g1, h))
        assertNotNull(ListHeadings.setFolded(v, h, true))
        assertNotNull(ListHeadings.newName(v, h))
        val second = ListHeadings.newHeading(v, c3)!!.headings[1].headingId
        assertNotNull(ListHeadings.moveHeadingUp(v, second))
        assertEquals(listOf(second, h), ListHeadings.read(v).headings.map { it.headingId })
        assertNotNull(ListHeadings.moveHeadingDown(v, second))
        assertNotNull(ListHeadings.replaceMember(v, c1, c2))
        assertNotNull(ListHeadings.dropMember(v, g1))
        val now = ListHeadings.read(v)
        assertEquals(listOf(c2), now.heading(h)!!.memberIds)
        assertTrue(now.heading(h)!!.folded)
        assertNotNull(ListHeadings.removeHeading(v, h))
        assertEquals(listOf(second), ListHeadings.read(v).headings.map { it.headingId })
        assertNull(ListHeadings.removeHeading(v, h), "not possible: null, nothing written")
        assertEquals(listOf(listOf(c2)), ListHeadings.layout(v, listOf(c2)).let { listOf(it.looseIds) })
    }

    @Test
    fun vault_aFailedWrite_answersNull_andChangesNothing() {
        val inner = vaultWith(c1, c2)
        ListHeadings.newHeading(inner, c1)
        val before = inner.getMeta(ListHeadings.META_KEY)
        val failing = object : VaultDatabase by inner {
            override fun putMeta(key: String, value: String) = throw RuntimeException("injected write error")
        }
        assertNull(ListHeadings.moveMember(failing, c2, ListHeadings.read(inner).headings[0].headingId))
        assertNull(ListHeadings.newHeading(failing, c2))
        assertEquals(before, inner.getMeta(ListHeadings.META_KEY))
    }

    @Test
    fun vault_aReadThatFailed_isNeverTakenForNoDocument() {
        val inner = vaultWith(c1, c2)
        ListHeadings.newHeading(inner, c1)
        val before = inner.getMeta(ListHeadings.META_KEY)
        // A throwing read: no write, and read() shows no headings (nobody hidden).
        val throwing = object : VaultDatabase by inner {
            override fun getMeta(key: String): String? = throw RuntimeException("injected read error")
        }
        assertTrue(ListHeadings.read(throwing).isEmpty)
        assertNull(ListHeadings.newHeading(throwing, c2))
        // The iOS shape: a failed read answers null while the key exists.
        val nullRead = object : VaultDatabase by inner {
            override fun getMeta(key: String): String? = null
        }
        assertNull(ListHeadings.newHeading(nullRead, c2), "the user's headings are not replaced")
        // …and a key scan that could not run is no proof of absence either.
        val noScan = object : VaultDatabase by vaultWith(c2) {
            override fun metaKeysOrNull(): List<String>? = null
        }
        assertNull(ListHeadings.newHeading(noScan, c2))
        assertEquals(before, inner.getMeta(ListHeadings.META_KEY))
    }

    @Test
    fun vault_aDamagedValue_isReplacedByTheNextSuccessfulWrite() {
        for (damaged in listOf("{\"v\":1,\"h\":[", "{broken", "{\"h\":[],\"v\":1,\"x\":0}", "")) {
            val v = vaultWith(c1)
            v.putMeta(ListHeadings.META_KEY, damaged)
            assertTrue(ListHeadings.read(v).isEmpty)
            val s = ListHeadings.newHeading(v, c1)!!
            assertEquals(ListHeadings.encode(s), v.getMeta(ListHeadings.META_KEY), "<$damaged> is replaced")
        }
    }

    @Test
    fun vault_aDocumentOfAnotherVersion_isNeverWrittenOver() {
        val other = "{\"v\":2,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}],\"x\":[[[[[1]]]]]}"
        for (raw in listOf(other, "{\"v\":0}", " {\n \"v\" : 17 , \"anything\": true}", "{\"v\":99999999999999999999")) {
            assertTrue(ListHeadings.isOtherVersion(raw), raw)
            val v = vaultWith(c1, c2, groups = listOf(g1))
            v.putMeta(ListHeadings.META_KEY, raw)
            assertTrue(ListHeadings.read(v).isEmpty, "shown without headings")
            assertTrue(ListHeadings.layout(v, listOf(c1, c2)).looseIds == listOf(c1, c2), "nobody hidden")
            assertNull(ListHeadings.setFolded(v, "a", true), "a fold tap")
            assertNull(ListHeadings.newHeading(v, null))
            assertNull(ListHeadings.newHeading(v, c2))
            assertNull(ListHeadings.moveMember(v, g1, "a"))
            assertNull(ListHeadings.moveMember(v, c1, null))
            assertNull(ListHeadings.newName(v, "a"))
            assertNull(ListHeadings.moveHeadingUp(v, "a"))
            assertNull(ListHeadings.moveHeadingDown(v, "a"))
            assertNull(ListHeadings.removeHeading(v, "a"))
            assertNull(ListHeadings.dropMember(v, c1))
            assertNull(ListHeadings.replaceMember(v, c1, c2))
            assertEquals(raw, v.getMeta(ListHeadings.META_KEY), "survives every edit")
        }
        // Version 1 (also with whitespace or a leading zero) and shapes that do not open with "v" are not "another version".
        for (raw in listOf("{\"v\":1,\"h\":[]}", " { \"v\" :1", "{\"v\":01,\"h\":[]}", "{\"h\":[],\"v\":2}", "{\"v\":\"2\"}", "{\"v\":-2}", "{broken", "")) {
            assertFalse(ListHeadings.isOtherVersion(raw), raw)
        }
        // A delete of an id it names takes the whole document (privacy first); one it does not name leaves it.
        val v = vaultWith(c1, c2)
        v.putMeta(ListHeadings.META_KEY, other)
        v.deleteContact(c2)
        assertEquals(other, v.getMeta(ListHeadings.META_KEY))
        v.deleteContact(c1)
        assertNull(v.getMeta(ListHeadings.META_KEY))
    }

    @Test
    fun vault_anIdThatIsNotAContactOrGroupNow_isNeverPutUnderAHeading() {
        val v = vaultWith(c1, c3, groups = listOf(g1))
        val h = ListHeadings.newHeading(v, c1)!!.headings[0].headingId
        val before = v.getMeta(ListHeadings.META_KEY)
        assertNull(ListHeadings.newHeading(v, c2), "new heading with an unknown id")
        assertNull(ListHeadings.moveMember(v, c2, h), "move of an unknown id")
        assertNull(ListHeadings.replaceMember(v, c1, c2), "replace with an unknown id")
        assertEquals(before, v.getMeta(ListHeadings.META_KEY), "nothing written")
        // A chat group is found by the second lookup; taking an id OUT needs no lookup.
        assertNotNull(ListHeadings.moveMember(v, g1, h))
        assertNotNull(ListHeadings.moveMember(v, "gone-id", null), "already loose: nothing to write")
        // A lookup that fails is "no".
        val failing = object : VaultDatabase by v {
            override fun getContact(contactId: String): ContactRecord? = throw RuntimeException("injected")
            override fun getGroup(groupId: String): GroupRecord? = throw RuntimeException("injected")
        }
        assertNull(ListHeadings.moveMember(failing, c1, ListHeadings.newHeading(v, c3)!!.headings[1].headingId))
        // The secret of the looked-up record is wiped (the vault keeps its own copy).
        assertTrue(v.getContact(c1)!!.sharedSecret.any { it != 0.toByte() })
    }

    @Test
    fun aDeleteWhileAMoveCardIsOpen_leavesNoIdBehind() {
        // The card was opened on g1 and c2; then a remote removal / another flow deleted both;
        // then the user picks a heading. The edit runs after the delete and must not write them back.
        val v = vaultWith(c1, c2, groups = listOf(g1))
        val h = ListHeadings.newHeading(v, c1)!!.headings[0].headingId
        assertNotNull(ListHeadings.moveMember(v, g1, h))
        v.deleteGroup(g1)
        v.deleteContact(c2)
        assertNull(ListHeadings.moveMember(v, g1, h))
        assertNull(ListHeadings.moveMember(v, c2, h))
        assertNull(ListHeadings.newHeading(v, g1))
        assertNull(ListHeadings.replaceMember(v, c1, c2))
        val raw = v.getMeta(ListHeadings.META_KEY)!!
        assertFalse(raw.contains(g1)); assertFalse(raw.contains(c2))
        assertEquals(h, ListHeadings.read(v).headingOf(c1))
    }

    @Test
    fun delete_dropsTheContact_andTheGroup_inTheVault() {
        val v = InMemoryVault()
        v.insertContact(ContactRecord(c1, ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        v.insertContact(ContactRecord(c2, ByteArray(32) { 2 }, 1, "Pale Owl", 0L))
        v.insertGroup(GroupRecord(groupId = g1, name = "g", myMemberId = "me", adminMemberId = "me", epoch = 0, createdAt = 0))
        val h = ListHeadings.newHeading(v, c1)!!.headings[0].headingId
        ListHeadings.moveMember(v, c2, h)
        ListHeadings.moveMember(v, g1, h)
        v.insertContact(ContactRecord(c3, ByteArray(32) { 3 }, 1, "Misty Lynx", 0L))
        ListHeadings.moveMember(v, c3, h)
        v.deleteContact(c1)
        assertEquals(listOf(c2, g1, c3), ListHeadings.read(v).heading(h)!!.memberIds)
        assertFalse(v.getMeta(ListHeadings.META_KEY)!!.contains(c1), "no trace of the deleted contact")
        v.deleteGroup(g1)
        assertFalse(v.getMeta(ListHeadings.META_KEY)!!.contains(g1), "no trace of the left group")
        // Through the ordinary full delete both screens run.
        assertTrue(deleteContactAndPurgeRelay(v, null, c2))
        assertFalse(v.getMeta(ListHeadings.META_KEY)!!.contains(c2))
        assertEquals(listOf(c3), ListHeadings.read(v).heading(h)!!.memberIds, "the heading stays while it has a member")
        // A delete of an id under no heading leaves the document as it is.
        val before = v.getMeta(ListHeadings.META_KEY)
        v.deleteContact("99999999-9999-4999-8999-999999999999")
        assertEquals(before, v.getMeta(ListHeadings.META_KEY))
    }

    @Test
    fun delete_ofTheLastMember_removesTheHeading_andTheLastHeadingLeavesNoHeadings() {
        val v = vaultWith(c1, c2, groups = listOf(g1))
        val a = ListHeadings.newHeading(v, c1)!!.headings[0].headingId
        val b = ListHeadings.newHeading(v, g1)!!.headings[1].headingId
        ListHeadings.moveMember(v, c2, b)
        v.deleteContact(c1)   // the last contact under a
        assertNull(ListHeadings.read(v).heading(a))
        assertEquals(listOf(b), ListHeadings.read(v).headings.map { it.headingId })
        v.deleteContact(c2)
        v.deleteGroup(g1)     // the last group under b, the only heading left
        assertEquals("{\"v\":1,\"h\":[]}", v.getMeta(ListHeadings.META_KEY), "no headings: the empty document")
        assertTrue(ListHeadings.read(v).isEmpty)
        // A stored empty heading (an older document) shows nothing and goes with the next write.
        val w = vaultWith(c1, c3)
        w.putMeta(ListHeadings.META_KEY, "{\"v\":1,\"h\":[{\"id\":\"e\",\"n\":\"Asgard\",\"f\":0,\"m\":[]}," +
            "{\"id\":\"k\",\"n\":\"Gimle\",\"f\":0,\"m\":[\"$c3\",\"bad id\"]}," +
            "{\"id\":\"z\",\"n\":\"Vigrid\",\"f\":0,\"m\":[\"bad id\"]}]}")
        assertEquals(listOf("k"), ListHeadings.read(w).headings.map { it.headingId }, "empty after cleaning: dropped")
        assertFalse("Asgard" in ListHeadings.read(w).takenNames())
        assertNotNull(ListHeadings.moveMember(w, c1, "k"))
        assertFalse(w.getMeta(ListHeadings.META_KEY)!!.contains("\"e\""), "normalised by the write")
        // A new heading without a member is refused in the vault too.
        val before = w.getMeta(ListHeadings.META_KEY)
        assertNull(ListHeadings.newHeading(w, null))
        assertEquals(before, w.getMeta(ListHeadings.META_KEY))
    }

    @Test
    fun delete_ofAnIdInADamagedDocument_removesTheDocument_andAnUnreadableOneNeverBlocksTheDelete() {
        val v = InMemoryVault()
        v.insertContact(ContactRecord(c1, ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        v.putMeta(ListHeadings.META_KEY, "{\"v\":1,\"h\":[{\"id\":\"a\",\"n\":\"Asgard\",\"f\":0,\"m\":[\"$c1\"]}")
        v.deleteContact(c1)
        assertNull(v.getMeta(ListHeadings.META_KEY), "it showed nothing and named the deleted id")
        // A damaged document that does not name the id is left alone.
        v.putMeta(ListHeadings.META_KEY, "{broken")
        v.deleteContact(c2)
        assertEquals("{broken", v.getMeta(ListHeadings.META_KEY))
        // Purge action rules.
        assertSame(ListHeadingsPurge.Keep, ListHeadings.purgeActionFor(null, c1))
        assertSame(ListHeadingsPurge.Keep, ListHeadings.purgeActionFor(ListHeadings.encode(one(c2)), c1))
        assertSame(ListHeadingsPurge.Keep, ListHeadings.purgeActionFor(ListHeadings.encode(one(c1)), ""))
        val throwing = object : VaultDatabase by InMemoryVault() {
            override fun getMeta(key: String): String? = throw RuntimeException("injected")
        }
        assertSame(ListHeadingsPurge.Keep, ListHeadings.purgeActionIn(throwing, c1))
    }

    @Test
    fun pairAgain_carriesThePlace_toTheNewContact() {
        val v = InMemoryVault()
        v.insertContact(ContactRecord(c1, ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        v.insertContact(ContactRecord(c2, ByteArray(32) { 2 }, 1, "Pale Owl", 0L))
        v.insertContact(ContactRecord(c3, ByteArray(32) { 4 }, 1, "Misty Lynx", 0L))
        val made = ListHeadings.newHeading(v, c3)!!
        val h = made.headings[0].headingId
        ListHeadings.moveMember(v, c1, h)
        ListHeadings.setFolded(v, h, true)
        v.insertContact(ContactRecord("new-contact", ByteArray(32) { 3 }, 1, "Quiet Fox", 0L))
        assertTrue(PairAgain.retire(v, null, null, c1, "new-contact"))
        val s = ListHeadings.read(v)
        assertEquals(listOf(c3, "new-contact"), s.heading(h)!!.memberIds, "the new contact takes the old one's place")
        assertNull(s.headingOf(c1))
        assertTrue(s.heading(h)!!.folded)
        // Old contact under no heading: the new one stays where it is.
        assertTrue(PairAgain.retire(v, null, null, c2, c3))
        assertEquals(h, ListHeadings.read(v).headingOf(c3))
        // A new id that is not in the vault is not placed; the old one is still deleted.
        ListHeadings.moveMember(v, "new-contact", h)
        v.insertContact(ContactRecord(c1, ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        ListHeadings.moveMember(v, c1, h)
        assertTrue(PairAgain.retire(v, null, null, c1, "not-saved"))
        assertNull(ListHeadings.read(v).headingOf("not-saved"))
        assertNull(ListHeadings.read(v).headingOf(c1))
        // Without a new id it is the ordinary delete.
        assertTrue(PairAgain.retire(v, null, null, "new-contact"))
        assertNull(ListHeadings.read(v).headingOf("new-contact"))
    }

    @Test
    fun aMove_carriesTheHeadings() {
        val from = V3TestVault()
        from.insertContact(ContactRecord(c1, ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        val h = ListHeadings.newHeading(from, c1)!!.headings[0].headingId
        ListHeadings.setFolded(from, h, true)
        assertTrue(MoveMetaPolicy.isAllowedKey(ListHeadings.META_KEY))
        val snapshot = VaultSnapshotIo.export(from)
        assertTrue(ListHeadings.META_KEY in snapshot.meta, "the export carries it")
        val bundle = MigrationBundle(
            schema = MigrationBundleCodec.exportSchemaFor(snapshot), from = MigrationBundle.FROM_ANDROID,
            createdMs = 1L, bundleId = MoveHandleCodec.newBundleId(), snapshot = snapshot,
        )
        val decoded = MigrationBundleCodec.decodeFromString(MigrationBundleCodec.encodeToString(bundle))
        val to = V3TestVault()
        VaultSnapshotIo.import(to, decoded.snapshot, MoveConstants.COUNTER_JUMP, decoded.bundleId)
        assertEquals(from.getMeta(ListHeadings.META_KEY), to.getMeta(ListHeadings.META_KEY))
        assertEquals(h, ListHeadings.read(to).headingOf(c1))
    }

    @Test
    fun theKey_isNoPerContactResidue_andIsErasedByAWipe() {
        val k = ListHeadings.META_KEY
        assertEquals("list_headings_v1", k)
        for (id in listOf(c1, g1, "")) {
            assertFalse(k in ratchetMetaKeysForContact(id))
            assertFalse(isGroupMetaResidueForGroup(k, id))
            assertFalse(isGroupMetaResidueForContact(k, id))
            assertFalse(isScreenshotNoticeResidueForGroup(k, id))
            assertFalse(isScreenshotNoticeResidueForContact(k, id))
            assertFalse(isGroupInviteResidueForGroup(k, id))
            assertFalse(isGroupInviteResidueForContact(k, id))
            assertFalse(isGroupV2ResidueForGroup(k, id))
            assertFalse(isGroupV2ResidueForContact(k, id))
        }
        assertFalse(isReferralMetaKey(k))
        val v = vaultWith(c1)
        assertNotNull(ListHeadings.newHeading(v, c1))
        v.wipeAllTables()
        assertNull(v.getMeta(k))
    }

    // --- helpers ------------------------------------------------------------------------

    /** A vault holding [contacts] as contacts and [groups] as chat groups (an edit only places ids the vault has). */
    private fun vaultWith(vararg contacts: String, groups: List<String> = emptyList()): InMemoryVault {
        val v = InMemoryVault()
        for ((i, id) in contacts.withIndex()) v.insertContact(ContactRecord(id, ByteArray(32) { (i + 1).toByte() }, 1, "Quiet Fox", 0L))
        for (g in groups) v.insertGroup(GroupRecord(groupId = g, name = "g", epoch = 0, adminMemberId = "me", myMemberId = "me", createdAt = 0))
        return v
    }

    /** A tiny deterministic generator (the same sequence on every platform). */
    private class Lcg(seed: Long) {
        private var x = seed
        fun next(bound: Int): Int {
            x = (x * 6364136223846793005L + 1442695040888963407L)
            return ((x ushr 33) % bound).toInt()
        }
    }

    private fun <T> List<T>.shuffledBy(rng: Lcg): List<T> {
        val l = toMutableList()
        for (i in l.indices.reversed()) {
            val j = rng.next(i + 1)
            val t = l[i]; l[i] = l[j]; l[j] = t
        }
        return l
    }

    /** A document of the right shape over [pool], with duplicates, unknown ids and bad entries. */
    private fun randomDocument(rng: Lcg, pool: List<String>): String {
        val n = rng.next(6)
        return "{\"v\":1,\"h\":[" + (0 until n).joinToString(",") { h ->
            val id = when (rng.next(10)) { 0 -> "bad id"; 1 -> "h0"; else -> "h$h" }
            val name = when (rng.next(10)) { 0 -> "Bad Name"; 1 -> "Asgard"; else -> ContactAliasGenerator.PLACES[rng.next(40)] }
            val members = (0 until rng.next(8)).joinToString(",") {
                when (rng.next(10)) {
                    0 -> "\"unknown-${rng.next(5)}\""
                    1 -> "\"bad id\""
                    else -> "\"${pool[rng.next(pool.size)]}\""
                }
            }
            "{\"id\":\"$id\",\"n\":\"$name\",\"f\":${rng.next(2)},\"m\":[$members]}"
        } + "]}"
    }

    /** One byte-level damage: cut, drop, duplicate or replace a character. */
    private fun mutate(raw: String, rng: Lcg): String {
        if (raw.isEmpty()) return raw
        val i = rng.next(raw.length)
        val alphabet = "{}[]\",:01x\\ "
        val junk = alphabet[rng.next(alphabet.length)]
        return when (rng.next(4)) {
            0 -> raw.substring(0, i)
            1 -> raw.removeRange(i, i + 1)
            2 -> raw.substring(0, i) + raw[i] + raw.substring(i)
            else -> raw.substring(0, i) + junk + raw.substring(i + 1)
        }
    }
}
