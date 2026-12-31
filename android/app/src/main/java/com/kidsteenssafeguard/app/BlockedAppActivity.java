package com.kidsteenssafeguard.app;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Full-screen "Blocked by parent" cover shown when a locked app opens. */
public class BlockedAppActivity extends Activity {
    public static final String EXTRA_PACKAGE = "blocked_pkg";
    public static final String EXTRA_LABEL = "blocked_label";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        render(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        render(intent);
    }

    int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    GradientDrawable rounded(int fill, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        if (stroke != 0) g.setStroke(dp(1.5f), stroke);
        return g;
    }

    void render(Intent intent) {
        String pkg = intent == null ? "" : intent.getStringExtra(EXTRA_PACKAGE);
        String label = intent == null ? "" : intent.getStringExtra(EXTRA_LABEL);
        if (label == null || label.isEmpty()) label = (pkg == null || pkg.isEmpty()) ? "This app" : pkg;

        Typeface heading = Typeface.createFromAsset(getAssets(), "fonts/baloo2_bold.ttf");
        Typeface bodyBold = Typeface.createFromAsset(getAssets(), "fonts/nunito_bold.ttf");

        FrameLayout root = new FrameLayout(this);
        ImageView bg = new ImageView(this);
        bg.setImageResource(R.drawable.background);
        bg.setScaleType(ImageView.ScaleType.CENTER_CROP);
        root.addView(bg, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        View shade = new View(this);
        shade.setBackgroundColor(0xCC030A18);
        root.addView(shade, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setGravity(Gravity.CENTER);
        outer.setPadding(dp(24), dp(32), dp(24), dp(32));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(dp(24), dp(30), dp(24), dp(30));
        card.setBackground(rounded(0xE60A1A33, 0xFF6EA8FF, 24));

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(96), dp(96));
        lp.bottomMargin = dp(12);
        card.addView(logo, lp);

        TextView title = new TextView(this);
        title.setText("Blocked by parent");
        title.setTextSize(30);
        title.setTypeface(heading);
        title.setTextColor(Color.WHITE);
        title.setGravity(Gravity.CENTER);
        card.addView(title);

        TextView msg = new TextView(this);
        msg.setText(label + " is locked by Kids/Teens SafeGuard.\n\nAsk a parent to allow it on the parent website or in SafeGuard Parent options.");
        msg.setTextSize(17);
        msg.setTypeface(bodyBold);
        msg.setTextColor(0xFFE6F0FF);
        msg.setGravity(Gravity.CENTER);
        msg.setLineSpacing(0, 1.15f);
        LinearLayout.LayoutParams mp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        mp.setMargins(0, dp(14), 0, dp(22));
        card.addView(msg, mp);

        Button home = new Button(this);
        home.setText("Go to Home screen");
        home.setAllCaps(false);
        home.setTextSize(20);
        home.setTypeface(heading);
        home.setTextColor(Color.WHITE);
        home.setGravity(Gravity.CENTER);
        home.setPadding(dp(22), dp(14), dp(22), dp(14));
        home.setBackground(rounded(0xE61B4F9C, 0xFF6EA8FF, 18));
        home.setStateListAnimator(null);
        home.setMinHeight(dp(58));
        home.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { goHome(); }
        });
        card.addView(home, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        outer.addView(card, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(outer, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(root);
    }

    void goHome() {
        try {
            Intent home = new Intent(Intent.ACTION_MAIN);
            home.addCategory(Intent.CATEGORY_HOME);
            home.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(home);
        } catch (Throwable ignored) { }
        finish();
    }

    @Override
    public void onBackPressed() {
        goHome();
    }
}
