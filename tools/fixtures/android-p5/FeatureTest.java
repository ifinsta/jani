package org.jani.fixture.test;

import org.jani.fixture.MainActivity;
import android.test.ActivityInstrumentationTestCase2;

public class FeatureTest extends ActivityInstrumentationTestCase2<MainActivity> {
    public FeatureTest() { super(MainActivity.class); }
    public void testCheckUpdatesStatusOnce() throws Throwable {
        MainActivity a = getActivity();
        assertEquals("Requests checked: 0", a.status.getText().toString());
        runTestOnUiThread(() -> a.check.performClick());
        getInstrumentation().waitForIdleSync();
        assertEquals("Requests checked: 1", a.status.getText().toString());
        runTestOnUiThread(() -> a.check.performClick());
        getInstrumentation().waitForIdleSync();
        assertEquals("Requests checked: 2", a.status.getText().toString());
        assertTrue(a.check.getHeight() >= Math.round(48 * a.getResources().getDisplayMetrics().density));
    }
}
