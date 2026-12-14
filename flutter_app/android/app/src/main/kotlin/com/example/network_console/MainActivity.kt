package com.example.network_console

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.documentfile.provider.DocumentFile
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import mobile.BridgeNode
import mobile.Mobile
import mobile.StorageBridge
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap

class MainActivity : FlutterActivity() {
    private val channelName = "network_console/core"
    private val safRequestCode = 9042

    private var bridgeNode: BridgeNode? = null
    private var pendingTreeResult: MethodChannel.Result? = null
    private val shareRoots = ConcurrentHashMap<String, Uri>()

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName).setMethodCallHandler { call, result ->
            when (call.method) {
                "startCore" -> {
                    val configJson = call.argument<String>("configJson") ?: "{}"
                    Thread {
                        try {
                            if (bridgeNode == null) {
                                bridgeNode = Mobile.newBridgeNode()
                            }
                            val cfgObj = JSONObject(configJson)
                            cfgObj.put("data_dir", filesDir.absolutePath)
                            val info = bridgeNode!!.start(cfgObj.toString(), AndroidSafBridge())
                            runOnUiThread { result.success(info) }
                        } catch (e: Exception) {
                            runOnUiThread { result.error("START_ERR", e.message, null) }
                        }
                    }.start()
                }
                "stopCore" -> {
                    Thread {
                        try {
                            bridgeNode?.stop()
                            runOnUiThread { result.success(true) }
                        } catch (e: Exception) {
                            runOnUiThread { result.error("STOP_ERR", e.message, null) }
                        }
                    }.start()
                }
                "pickSafDirectory" -> {
                    if (pendingTreeResult != null) {
                        result.error("BUSY", "Directory picker already active", null)
                        return@setMethodCallHandler
                    }
                    pendingTreeResult = result
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                    }
                    startActivityForResult(intent, safRequestCode)
                }
                "registerSafShare" -> {
                    val shareId = call.argument<String>("shareId") ?: ""
                    val uriStr = call.argument<String>("uri") ?: ""
                    if (shareId.isNotEmpty() && uriStr.isNotEmpty()) {
                        shareRoots[shareId] = Uri.parse(uriStr)
                        result.success(true)
                    } else {
                        result.error("INVALID_ARG", "shareId and uri required", null)
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == safRequestCode) {
            val res = pendingTreeResult
            pendingTreeResult = null
            if (resultCode == Activity.RESULT_OK && data?.data != null) {
                val uri = data.data!!
                val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                try {
                    contentResolver.takePersistableUriPermission(uri, flags)
                } catch (_: SecurityException) {
                }
                res?.success(uri.toString())
            } else {
                res?.success(null)
            }
        }
    }

    override fun onDestroy() {
        bridgeNode?.stop()
        super.onDestroy()
    }

    inner class AndroidSafBridge : StorageBridge {
        private fun resolveDoc(shareID: String, relPath: String): DocumentFile? {
            val rootUri = shareRoots[shareID] ?: return null
            var cur = DocumentFile.fromTreeUri(this@MainActivity, rootUri) ?: return null
            val parts = relPath.split("/").filter { it.isNotEmpty() && it != "." }
            for (part in parts) {
                if (part == "..") return null
                cur = cur.findFile(part) ?: return null
            }
            return cur
        }

        override fun listDirJSON(shareID: String, relPath: String): String {
            val dir = resolveDoc(shareID, relPath) ?: throw Exception("directory not found")
            val arr = JSONArray()
            for (f in dir.listFiles()) {
                arr.put(JSONObject().apply {
                    put("name", f.name ?: "")
                    put("is_dir", f.isDirectory)
                    put("size", f.length())
                })
            }
            return arr.toString()
        }

        override fun statJSON(shareID: String, relPath: String): String {
            val doc = resolveDoc(shareID, relPath) ?: throw Exception("file not found")
            return JSONObject().apply {
                put("name", doc.name ?: "")
                put("is_dir", doc.isDirectory)
                put("size", doc.length())
            }.toString()
        }

        override fun readFileChunk(shareID: String, relPath: String, offset: Long, length: Long): ByteArray {
            val doc = resolveDoc(shareID, relPath) ?: throw Exception("file not found")
            val pfd: ParcelFileDescriptor = contentResolver.openFileDescriptor(doc.uri, "r")
                ?: throw Exception("cannot open file")
            pfd.use {
                FileInputStream(it.fileDescriptor).use { fis ->
                    fis.channel.position(offset)
                    val buf = ByteArray(length.toInt())
                    val n = fis.read(buf)
                    return if (n <= 0) ByteArray(0) else buf.copyOf(n)
                }
            }
        }

        override fun writeFileChunk(shareID: String, relPath: String, offset: Long, data: ByteArray) {
            val rootUri = shareRoots[shareID] ?: throw Exception("unknown share")
            var dir = DocumentFile.fromTreeUri(this@MainActivity, rootUri) ?: throw Exception("invalid share root")
            val parts = relPath.split("/").filter { it.isNotEmpty() && it != "." }
            if (parts.isEmpty()) throw Exception("invalid path")
            for (i in 0 until parts.size - 1) {
                val p = parts[i]
                if (p == "..") throw Exception("traversal denied")
                dir = dir.findFile(p) ?: dir.createDirectory(p) ?: throw Exception("mkdir failed")
            }
            val fileName = parts.last()
            val target = dir.findFile(fileName) ?: dir.createFile("application/octet-stream", fileName)
                ?: throw Exception("createFile failed")
            val pfd = contentResolver.openFileDescriptor(target.uri, "rw") ?: throw Exception("cannot open for write")
            pfd.use {
                FileOutputStream(it.fileDescriptor).use { fos ->
                    fos.channel.position(offset)
                    fos.write(data)
                }
            }
        }

        override fun mkdir(shareID: String, relPath: String) {
            val rootUri = shareRoots[shareID] ?: throw Exception("unknown share")
            var dir = DocumentFile.fromTreeUri(this@MainActivity, rootUri) ?: throw Exception("invalid share root")
            val parts = relPath.split("/").filter { it.isNotEmpty() && it != "." }
            for (p in parts) {
                if (p == "..") throw Exception("traversal denied")
                dir = dir.findFile(p) ?: dir.createDirectory(p) ?: throw Exception("mkdir failed")
            }
        }
    }
}
