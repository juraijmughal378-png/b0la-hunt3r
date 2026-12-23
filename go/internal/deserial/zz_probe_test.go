package deserial

import (
 "fmt"
 "testing"
 "github.com/juraijmughal378-png/b0la-hunt3r/go/internal/injectmark"
 "github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
 "github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protopollution"
)
func exx(id,method,url string,status int,req,resp string) models.Exchange { return models.Exchange{IdentityLabel:id,Method:method,URL:url,Status:status,RequestBody:req,ResponseBody:resp} }
func TestZZProbe(t *testing.T){
 des := map[string]string{
  "php count lie empty": `O:8:"stdClass":1:{}`,
  "php count lie 999": `O:8:"stdClass":999:{}`,
  "php brace unrelated": `O:8:"stdClass":0:{ {"x":1}`,
  "php C datalen lie": `C:8:"stdClass":999:{}`,
  "java hex nonhex suffix": `{"data":"aced0005zzzz"}`,
  "java hex odd": `{"data":"aced00057"}`,
  "dotnet hex nonhex": `{"data":"0001000000ffffffffzzzz"}`,
  "java b64 short9": `{"data":"rO0ABAAAA"}`,
  "java b64 padgarbage": `{"data":"rO0AB===AAAA"}`,
  "dotnet b64 short": `{"data":"AAEAAAD/////AAAA"}`,
  "yaml unicode tag": "value: !!python/unicode 'x'\n",
  "yaml bytes tag": "value: !!python/bytes 'x'\n",
  "yaml tuple tag": "value: !!python/tuple [1,2]\n",
  "yaml excl entity": `data=&excl;&excl;python/object/apply:os.system`,
  "yaml sol entity": `data=!!python&sol;object&sol;apply:os.system`,
  "yaml colon entity": `data=!!python/object/apply&colon;os.system`,
  "pickle b64 dp dot": `{"data":"KGRwLg=="}`, // (dp.
  "pickle b64 cos dot": `{"data":"Y29zCi4="}`, // cos\n.
  "pickle raw dot far": "{\"a\":\"\x80\x02}\",\"b\":\"hello.world\"}",
  "dotnet typename sentence": `{"type":"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter."}`,
  "php leading slash class": `O:9:"\stdClass":0:{}`,
 }
 for n,b:=range des{ e:=Analyze([]models.Exchange{exx("alice","POST","https://h.test/load",200,b,"")}); fmt.Printf("DES %-28s entries=%d %v\n",n,len(e),e) }
 // identity/method leak
 e:=Analyze([]models.Exchange{exx("sk_live_1234567890abcdef","POST","https://h.test/load",200,`O:8:"stdClass":0:{}`,"")})
 fmt.Printf("DES identity leak detail=%q identities=%v\n",e[0].Detail(),e[0].Identities)
 e2:=Analyze([]models.Exchange{exx("alice","sk_live_1234567890abcdef","https://h.test/load",200,`O:8:"stdClass":0:{}`,"")})
 fmt.Printf("DES method leak detail=%q method=%q\n",e2[0].Detail(),e2[0].Method)

 proto := map[string]models.Exchange{
  "utf16 json": exx("alice","POST","https://h.test/x",200,"{\x00\"\x00_\x00_\x00p\x00r\x00o\x00t\x00o\x00_\x00_\x00\"\x00:\x00{\x00}\x00}\x00",""),
  "ctor array proto": exx("alice","POST","https://h.test/x?constructor[0][prototype][x]=1",200,"",""),
  "bracket dot inside": exx("alice","POST","https://h.test/x",200,"a[__proto__.x]=1",""),
  "spaced bracket quoted": exx("alice","POST","https://h.test/x",200,`a[ "__proto__" ][x]=1`,""),
  "triple encoded": exx("alice","POST","https://h.test/x?a%255B__proto__%255D=1",200,"",""), // double actually
  "identity leak": exx("sk_live_1234567890abcdef","POST","https://h.test/x",200,`{"__proto__":{}}`,""),
  "method leak": exx("alice","sk_live_1234567890abcdef","https://h.test/x",200,`{"__proto__":{}}`,""),
  "ctor alone": exx("alice","POST","https://h.test/x",200,`{"constructor":{"x":1}}`,""),
  "proto null": exx("alice","POST","https://h.test/x",200,`{"__proto__":null}`,""),
 }
 for n,x:=range proto{ e:=protopollution.Analyze([]models.Exchange{x}); if len(e)>0{fmt.Printf("PROTO %-24s entries=%d key=%s detail=%q id=%v method=%q\n",n,len(e),e[0].Key,e[0].Detail(),e[0].Identities,e[0].Method)}else{fmt.Printf("PROTO %-24s entries=0\n",n)} }

 inj := map[string]models.Exchange{
  "sig percent + invalid": exx("alice","GET","https://h.test/x",200,"","100% off you%20have%20an%20error%20in%20your%20sql%20syntax"),
  "sig json tab escape": exx("alice","GET","https://h.test/x",200,"",`{"error":"sql\tsyntax error"}`),
  "sig twig json backslash": exx("alice","GET","https://h.test/x",200,"",`{"error":"Twig\\Error\\SyntaxError"}`),
  "probe encoded + invalid pct": exx("alice","POST","https://h.test/x",403,"q=%27%20OR%201%3D1&note=100%zz",""),
  "probe url encoded + invalid": exx("alice","GET","https://h.test/x?q=%27%20OR%201%3D1&note=100%zz",403,"",""),
  "operator double encoded query": exx("alice","GET","https://h.test/x?user[%2524ne]=1",200,"",""),
  "operator spaced bracket": exx("alice","GET","https://h.test/x?user[ $ne ]=1",200,"",""),
  "sig underscore prefix": exx("alice","GET","https://h.test/x",200,"","error_mysql_fetch failed"),
  "probe comment slashstar path": exx("alice","GET","https://h.test/files/*",403,"",""),
  "operator semicolon value": exx("alice","POST","https://h.test/x",200,"note=a;$ne=1",""),
 }
 for n,x:=range inj{ e:=injectmark.Analyze([]models.Exchange{x}); fmt.Printf("INJ %-32s entries=%d %v\n",n,len(e),e) }
}
