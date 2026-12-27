package dev.vemodalen.shieldtest;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import java.util.ArrayList;

/** Installed separately, signed with the same disposable test certificate. */
public final class UnlockTest extends Instrumentation {
    private Bundle args;

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        args = arguments;
        start();
    }

    private static void collect(View node, ArrayList<TextView> views) {
        if (node instanceof TextView) views.add((TextView) node);
        if (node instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) node;
            for (int i = 0; i < group.getChildCount(); i++) collect(group.getChildAt(i), views);
        }
    }

    private String exercise(Activity activity) {
        ArrayList<TextView> views = new ArrayList<>();
        collect(activity.findViewById(android.R.id.content), views);
        TextView status = null;
        EditText input = null;
        Button unlock = null;
        for (TextView view : views) {
            if ("Resource locked".contentEquals(view.getText())) status = view;
            if (view instanceof EditText) input = (EditText) view;
            if (view instanceof Button && "Unlock".contentEquals(view.getText())) unlock = (Button) view;
        }
        if (status == null || input == null || unlock == null) return "missing_controls";
        String key = args.getString("resourceKey");
        input.setText((key.startsWith("1") ? "0" : "1") + key.substring(1));
        if (!unlock.performClick() || !"Access denied".contentEquals(status.getText())) return "wrong_key";
        input.setText(key);
        if (!unlock.performClick() || !("Unlocked " + args.getString("marker")).contentEquals(status.getText())) {
            return "correct_key";
        }
        return input.length() == 0 ? "passed" : "input_not_cleared";
    }

    @Override public void onStart() {
        Intent intent = new Intent(Intent.ACTION_MAIN);
        intent.setClassName("dev.vemodalen.shielddemo", "dev.vemodalen.shielddemo.MainActivity");
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        Activity activity = startActivitySync(intent);
        waitForIdleSync();
        Bundle report = new Bundle();
        runOnMainSync(() -> report.putString("check", exercise(activity)));
        finish(Activity.RESULT_OK, report);
    }
}
