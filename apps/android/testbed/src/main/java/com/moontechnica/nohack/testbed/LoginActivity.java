package com.moontechnica.nohack.testbed;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Base64;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.credentials.CreateCredentialResponse;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CredentialManager;
import androidx.credentials.CredentialManagerCallback;
import androidx.credentials.GetCredentialRequest;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.GetCredentialException;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * 自動入力とパスキーを確かめるための画面。
 * ユーザー名とパスワードの欄と、サイトの役をしてパスキーの作成・ログインを頼むボタンがある。
 * ログインでは、返ってきた署名を、作成のときに受け取った公開鍵で確かめる。
 * 「呼び出し方」を切り替えると、ブラウザの役（ページの場所を名乗り、文面のハッシュを自分で渡す）もできる。
 */
public class LoginActivity extends Activity {
    private static final String RP = "nohack-testbed.example";
    private static final int B64 = Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP;

    /** 呼び出し方。null はふつうのアプリ。それ以外は、ブラウザとして名乗るページの場所。 */
    private static final String[] ORIGINS = {null, "https://" + RP, "https://login." + RP, "https://evil.example"};
    private static final String[] ORIGIN_NAMES = {"アプリ", "ブラウザ", "ブラウザ（サブドメイン）", "ブラウザ（別サイト）"};

    private TextView result;
    private byte[] publicKey;
    private int mode;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        EditText user = new EditText(this);
        user.setHint("ユーザー名");
        user.setInputType(InputType.TYPE_CLASS_TEXT);
        EditText password = new EditText(this);
        password.setHint("パスワード");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button create = new Button(this);
        create.setText("パスキーを作成");
        create.setOnClickListener(v -> createPasskey());
        Button login = new Button(this);
        login.setText("パスキーでログイン");
        login.setOnClickListener(v -> loginWithPasskey());
        Button how = new Button(this);
        how.setText("呼び出し方: " + ORIGIN_NAMES[mode]);
        how.setOnClickListener(v -> {
            mode = (mode + 1) % ORIGINS.length;
            how.setText("呼び出し方: " + ORIGIN_NAMES[mode]);
        });
        result = new TextView(this);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad * 3, pad, pad);
        box.addView(user);
        box.addView(password);
        box.addView(create);
        box.addView(login);
        box.addView(how);
        box.addView(result);
        setContentView(box);
    }

    private static String challenge() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.encodeToString(bytes, B64);
    }

    /** ブラウザが作る文面（clientDataJSON）。 */
    private static byte[] clientData(String type, String challenge, String origin) throws Exception {
        return new JSONObject().put("type", type).put("challenge", challenge).put("origin", origin).put("crossOrigin", false)
            .toString().replace("\\/", "/").getBytes();
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private void createPasskey() {
        try {
            String origin = ORIGINS[mode];
            String challenge = challenge();
            JSONObject json = new JSONObject()
                .put("rp", new JSONObject().put("id", RP).put("name", "ログインの見本"))
                .put("user", new JSONObject().put("id", Base64.encodeToString("user-1".getBytes(), B64)).put("name", "tester@example.com").put("displayName", "Tester"))
                .put("challenge", challenge)
                .put("pubKeyCredParams", new JSONArray().put(new JSONObject().put("type", "public-key").put("alg", -7)))
                .put("authenticatorSelection", new JSONObject().put("residentKey", "required").put("userVerification", "required"));
            CredentialManager.create(this).createCredentialAsync(this,
                origin == null
                    ? new CreatePublicKeyCredentialRequest(json.toString())
                    : new CreatePublicKeyCredentialRequest(json.toString(), sha256(clientData("webauthn.create", challenge, origin)), false, origin),
                null, getMainExecutor(),
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override
                    public void onResult(CreateCredentialResponse response) {
                        try {
                            JSONObject r = new JSONObject(((CreatePublicKeyCredentialResponse) response).getRegistrationResponseJson()).getJSONObject("response");
                            publicKey = Base64.decode(r.getString("publicKey"), B64);
                            byte[] returned = Base64.decode(r.getString("clientDataJSON"), B64);
                            String from = returned.length == 0 ? "文面は自分で用意（" + origin + "）" : new JSONObject(new String(returned)).getString("origin").substring(0, 20);
                            result.setText("作成 OK: 公開鍵 " + publicKey.length + " バイト / " + from);
                        } catch (Exception e) {
                            result.setText("作成の結果を読めません: " + e);
                        }
                    }

                    @Override
                    public void onError(CreateCredentialException e) {
                        result.setText("作成の失敗: " + e.getClass().getSimpleName() + " " + e.getMessage());
                    }
                });
        } catch (Exception e) {
            result.setText("作成の失敗: " + e);
        }
    }

    private void loginWithPasskey() {
        try {
            String origin = ORIGINS[mode];
            String challenge = challenge();
            String json = new JSONObject().put("rpId", RP).put("challenge", challenge).put("userVerification", "required").toString();
            byte[] ownHash = origin == null ? null : sha256(clientData("webauthn.get", challenge, origin));
            GetCredentialRequest.Builder builder = new GetCredentialRequest.Builder()
                .addCredentialOption(origin == null ? new GetPublicKeyCredentialOption(json) : new GetPublicKeyCredentialOption(json, ownHash));
            if (origin != null) builder.setOrigin(origin);
            GetCredentialRequest request = builder.build();
            CredentialManager.create(this).getCredentialAsync(this, request, null, getMainExecutor(),
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override
                    public void onResult(GetCredentialResponse response) {
                        try {
                            JSONObject r = new JSONObject(((PublicKeyCredential) response.getCredential()).getAuthenticationResponseJson()).getJSONObject("response");
                            byte[] authData = Base64.decode(r.getString("authenticatorData"), B64);
                            byte[] clientData = Base64.decode(r.getString("clientDataJSON"), B64);
                            ByteArrayOutputStream signed = new ByteArrayOutputStream();
                            signed.write(authData);
                            signed.write(ownHash != null ? ownHash : sha256(clientData));
                            String verdict = "公開鍵なし（先に作成してください）";
                            if (publicKey != null) {
                                PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(publicKey));
                                Signature check = Signature.getInstance("SHA256withECDSA");
                                check.initVerify(key);
                                check.update(signed.toByteArray());
                                verdict = check.verify(Base64.decode(r.getString("signature"), B64)) ? "署名は正しい" : "署名が合わない";
                            }
                            result.setText("ログイン: " + verdict + " / 旗 " + (authData[32] & 0xff) + (ownHash != null ? " / ブラウザの文面で検証" : ""));
                        } catch (Exception e) {
                            result.setText("ログインの結果を読めません: " + e);
                        }
                    }

                    @Override
                    public void onError(GetCredentialException e) {
                        result.setText("ログインの失敗: " + e.getClass().getSimpleName() + " " + e.getMessage());
                    }
                });
        } catch (Exception e) {
            result.setText("ログインの失敗: " + e);
        }
    }
}
