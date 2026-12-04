package com.orvlabs.helm.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReleasesTest {
    @Test fun tagFromTheLatestRedirect() {
        assertEquals("v3.0.3", Releases.tagOf("https://github.com/traorecheikh/helm/releases/tag/v3.0.3"))
        assertEquals("v2.3", Releases.tagOf("/traorecheikh/helm/releases/tag/v2.3"))
        assertEquals("3.1.0", Releases.tagOf("https://github.com/traorecheikh/helm/releases/tag/3.1.0?x=1"))
        // No release yet, a login page, a tag that is not a version: no answer.
        assertNull(Releases.tagOf("https://github.com/traorecheikh/helm/releases"))
        assertNull(Releases.tagOf("https://github.com/login"))
        assertNull(Releases.tagOf("https://github.com/traorecheikh/helm/releases/tag/nightly"))
        assertNull(Releases.tagOf(null))
    }

    @Test fun onlyAHigherVersionIsNewer() {
        assertTrue(Releases.isNewer("v3.0.3", "3.0.1"))
        assertTrue(Releases.isNewer("v3.0.3", "2.3"))
        assertTrue(Releases.isNewer("v3.1", "3.0.9"))
        assertFalse(Releases.isNewer("v3.0.3", "3.0.3"))
        assertFalse(Releases.isNewer("v3.0", "3.0.0"))
        assertFalse(Releases.isNewer("v3.0.2", "3.0.3"))
        assertFalse(Releases.isNewer("v3.0.3-rc1", "3.0.1"))
        assertFalse(Releases.isNewer("v3.0.3", "3.0.3-debug"))
    }
}
