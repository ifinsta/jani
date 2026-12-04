package org.jani.fixture;

import android.app.Activity;
import android.os.Bundle;
import android.content.res.Configuration;
import android.graphics.Color;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    public TextView status;
    public Button check;
    private int count;
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        count = state == null ? 0 : state.getInt("count");
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
            == Configuration.UI_MODE_NIGHT_YES;
        int surface = Color.parseColor(dark ? "#101820" : "#F5F7FA");
        int ink = Color.parseColor(dark ? "#F1F5F9" : "#172033");
        getWindow().setStatusBarColor(Color.parseColor("#164E63"));
        getWindow().setNavigationBarColor(Color.parseColor("#164E63"));
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(surface);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(24), dp(24), dp(24), dp(24));
        TextView title = new TextView(this);
        title.setText("Request check");
        title.setTextSize(26);
        title.setTextColor(ink);
        content.addView(title);
        status = new TextView(this);
        status.setTextSize(18);
        status.setTextColor(ink);
        status.setPadding(0, dp(24), 0, dp(16));
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(status);
        check = new Button(this);
        check.setText("Check request");
        check.setAllCaps(false);
        check.setMinHeight(dp(48));
        check.setBackgroundTintList(android.content.res.ColorStateList.valueOf(Color.parseColor("#164E63")));
        check.setTextColor(Color.WHITE);
        content.addView(check, new LinearLayout.LayoutParams(-1, -2));
        check.setOnClickListener(v -> { count += 2; refresh(); });
        scroll.addView(content);
        setContentView(scroll);
        refresh();
    }

    private void refresh() { status.setText("Requests checked: " + count); }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("count", count);
        super.onSaveInstanceState(state);
    }
}
