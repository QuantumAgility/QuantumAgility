// SPDX-License-Identifier: AGPL-3.0-only
package main
import ("crypto/tls"; "encoding/json"; "fmt"; "os"; "time"; "net")
func main(){
 if len(os.Args)!=3 { os.Exit(2) }
 var group tls.CurveID
 switch os.Args[2] {case "X25519": group=tls.X25519; case "X25519MLKEM768": group=tls.X25519MLKEM768; default: os.Exit(2)}
 // Loopback-only fixture, intentionally untrusted ephemeral certificate.
 c,err:=tls.DialWithDialer(&netDialer,"tcp","127.0.0.1:"+os.Args[1],&tls.Config{MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,CurvePreferences:[]tls.CurveID{group},InsecureSkipVerify:true})
 result:=map[string]any{"requested":os.Args[2],"success":err==nil}
 if err!=nil {result["error"]=err.Error()} else {defer c.Close(); result["tls_version"]=c.ConnectionState().Version}
 if err:=json.NewEncoder(os.Stdout).Encode(result);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
var netDialer = net.Dialer{Timeout: 5*time.Second}
