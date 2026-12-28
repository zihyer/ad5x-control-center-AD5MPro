// SPDX-License-Identifier: GPL-3.0-only
package es.ad5x.control.community;

import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.Proxy;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

final class PrinterClient {
    static final class Result {
        final JSONObject data;
        final String error;
        Result(JSONObject data, String error) { this.data=data; this.error=error; }
    }
    static boolean localIp(String ip) {
        if (ip == null || !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) return false;
        String[] parts = ip.split("\\.");
        int[] n = new int[4];
        for (int i=0;i<4;i++) {
            n[i] = Integer.parseInt(parts[i]);
            if (n[i] > 255 || (parts[i].length() > 1 && parts[i].startsWith("0"))) return false;
        }
        return n[0]==10 || (n[0]==172 && n[1]>=16 && n[1]<=31) || (n[0]==192 && n[1]==168);
    }
    static boolean credentials(String sn, String pin) {
        return sn != null && pin != null && sn.length() > 0 && sn.length() <= 100 && pin.length() > 0 && pin.length() <= 50;
    }
    static Result fetch(String ip, String sn, String pin) {
        return request(ip,sn,pin,null);
    }
    static Result control(String ip,String sn,String pin,ControlPolicy.Action action){
        try{return request(ip,sn,pin,ControlPolicy.payload(action));}
        catch(Exception ex){return new Result(null,"No se pudo preparar la orden.");}
    }
    private static Result request(String ip, String sn, String pin, JSONObject payload) {
        HttpURLConnection conn = null;
        try {
            // Fixed local destination and two allowlisted routes. Never follow redirects.
            if(!localIp(ip)||!credentials(sn,pin))return new Result(null,"Datos de conexión no válidos.");
            conn = (HttpURLConnection) new URL("http://" + ip + ":8898"+(payload==null?"/detail":"/control")).openConnection(Proxy.NO_PROXY);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(3500);
            conn.setReadTimeout(3500);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json; charset=utf-8");
            // 5M Pro requires auth credentials to be nested inside a "jsonData" object
            // Try root-level credentials (like AD5X) - 5M Pro may use same structure for /detail
            JSONObject requestBody = new JSONObject()
                .put("serialNumber", sn)
                .put("checkCode", pin);
            if (payload != null) {
                // For /control endpoint, wrap payload in jsonData
                JSONObject jsonData = new JSONObject().put("serialNumber", sn).put("checkCode", pin);
                requestBody = new JSONObject()
                    .put("jsonData", jsonData)
                    .put("payload", payload);
            }
            byte[] body=requestBody.toString().getBytes(StandardCharsets.UTF_8);
            conn.setFixedLengthStreamingMode(body.length);
            try(OutputStream out=conn.getOutputStream()) { out.write(body); }
            int http=conn.getResponseCode();
            if (http != 200) { return new Result(null,"Respuesta HTTP " + http + ". Comprueba la red local y el firmware."); }
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            try(InputStream in = conn.getInputStream()) {
                byte[] chunk=new byte[4096]; int count,total=0;
                long deadline=android.os.SystemClock.elapsedRealtime()+5000;
                while((count=in.read(chunk))!=-1) {
                    total+=count;
                    if(total>512*1024 || android.os.SystemClock.elapsedRealtime()>deadline) throw new java.io.IOException();
                    buffer.write(chunk,0,count);
                }
            }
            JSONObject root = new JSONObject(new String(buffer.toByteArray(), StandardCharsets.UTF_8));
            int code = root.optInt("code", Integer.MIN_VALUE);
            if (code != 0) {
                String message;
                String rawMsg = root.optString("message", "");
                if (rawMsg.contains("SN is different") || rawMsg.contains("Access code is different")) {
                    message = "Número de serie o código de acceso (PIN) incorrectos.";
                } else if (rawMsg.contains("Lan mode error")) {
                    message = "Activa el modo 'Solo LAN' (LAN Only) en la pantalla de la impresora.";
                } else if (code == -1 || rawMsg.contains("Parameters is error")) {
                    message = "Formato de solicitud no válido. Revisa la configuración.";
                } else {
                    message = "Error de la impresora: " + (rawMsg.isEmpty() ? "Código " + code : rawMsg);
                }
                return new Result(null, message);
            }
            if(payload!=null)return new Result(new JSONObject().put("ack",true),"");
            JSONObject detail=root.optJSONObject("detail");
            if(detail==null || detail.optString("status","").isEmpty()) { return new Result(null,"Respuesta inesperada. Puede ser una variante de firmware."); }
            // Avoid forwarding unrelated registration codes and identifiers into the UI.
            // Updated field names for Flashforge Adventurer 5M Pro (single extruder + chamber)
            // Removing AD5x - specific multi-extruder logic and replacing with single extruder context
            JSONObject safe = new JSONObject();
            String[] fields = {
                "status", "printFileName", "printProgress", "estimatedTime", 
                "printDuration", "printLayer", "targetPrintLayer", 
                "nozzleTemp", "nozzleTargetTemp", // Replaced rightTemp/rightTargetTemp
                "platTemp", "platTargetTemp", 
                "chamberTemp", "chamberTargetTemp", // New for 5M Pro
                "coolingFanSpeed", "printSpeedAdjust", "errorCode", 
                "firmwareVersion", "jobID", "cameraStreamUrl" // Added camera URL
            };
            for (String field : fields) {
                if (detail.has(field)) {
                    safe.put(field, detail.get(field));
                }
            }
            return new Result(safe, "");
        } catch(SocketTimeoutException ex) { return new Result(null,"Tiempo de espera agotado. Comprueba que la impresora está encendida y en tu wifi."); }
        catch(Exception ex) { return new Result(null,"No se pudo consultar la impresora. Revisa la IP, la red y el modo Solo LAN."); }
        finally { if(conn!=null) conn.disconnect(); }
    }
}
