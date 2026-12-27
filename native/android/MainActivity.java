package dev.vemodalen.shielddemo;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private EditText input;
    private TextView result;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);
        root.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("Vemo Shield");
        title.setTextSize(30);
        title.setTextColor(0xff007767);
        root.addView(title);
        result = new TextView(this);
        result.setTextSize(18);
        result.setPadding(0, pad, 0, pad);
        result.setText("Resource locked");
        root.addView(result);
        input = new EditText(this);
        input.setHint("64-digit resource key");
        input.setSaveEnabled(false);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setImeOptions(EditorInfo.IME_ACTION_DONE);
        input.setOnEditorActionListener((view, action, event) -> {
            if (action != EditorInfo.IME_ACTION_DONE) return false;
            unlock();
            return true;
        });
        root.addView(input);
        Button button = new Button(this);
        button.setText("Unlock");
        button.setAllCaps(false);
        button.setOnClickListener(view -> unlock());
        root.addView(button);
        setContentView(root);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
    }

    private void unlock() {
        String key = input.getText().toString().trim();
        input.setText("");
        try (InputStream asset = getAssets().open("shield.vsa")) {
            byte[] data = ShieldResource.open(asset, key);
            result.setText(new JSONObject(new String(data, StandardCharsets.UTF_8)).getString("message"));
        } catch (Exception error) {
            result.setText("Access denied");
        }
    }
}
