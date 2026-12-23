package existoracle

import (
 "fmt"
 "testing"
 "github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)
func exAK(m,u string,s int,b string) models.Exchange { return models.Exchange{Method:m,URL:u,Status:s,ResponseBody:b,IdentityLabel:"alice"} }
func TestProbeAK(t *testing.T){
 cases:=[][]models.Exchange{
  // partial overlap cross-class
  {exAK("GET","https://h/orders/1",403,`{"error":"forbidden"}`),exAK("GET","https://h/orders/2",403,`{"error":"owner only"}`),exAK("GET","https://h/orders/3",404,`{"error":"forbidden"}`)},
  // echoed numeric id plain text
  {exAK("GET","https://h/orders/111111",404,"order 111111 not found"),exAK("GET","https://h/orders/222222",404,"order 222222 not found")},
  // echoed uuid plain
  {exAK("GET","https://h/orders/1",404,"order 550e8400-e29b-41d4-a716-446655440000 not found"),exAK("GET","https://h/orders/2",404,"order 6ba7b810-9dad-11d1-80b4-00c04fd430c8 not found")},
  // echoed short numeric json
  {exAK("GET","https://h/orders/1",404,`{"error":"not found","id":111}`),exAK("GET","https://h/orders/2",404,`{"error":"not found","id":222}`)},
  // secret in body short password value quoted <12, assignment?
  {exAK("GET","https://h/orders/1",403,`{"error":"denied","hint":"hunter2x"}`),exAK("GET","https://h/orders/2",403,`{"error":"denied","hint":"hunter2x"}`)},
  // query-param object ref: /orders?id=1 vs ?id=2 -> same template (query dropped) ok; but /orders?owner=.. ?
  // 403 on collection vs 404 item merging? /orders vs /orders/{id} distinct
  {exAK("GET","https://h/orders",403,`{"e":"x"}`),exAK("GET","https://h/orders/9",404,`{"e":"y"}`)},
  // trailing slash / case
  {exAK("GET","https://h/Orders/1",403,`{"e":"x"}`),exAK("GET","https://h/orders/2",404,`{"e":"y"}`)},
  // encoded slash id? /orders%2F1
  {exAK("GET","https://h/orders%2F1",403,`{"e":"x"}`),exAK("GET","https://h/orders/2",404,`{"e":"y"}`)},
  // semicolon etc
  // slug id: /orders/abc-def (non-id) distinct templates -> split missed, each inconclusive
  {exAK("GET","https://h/orders/invoice-alpha",403,`{"e":"x"}`),exAK("GET","https://h/orders/invoice-beta",404,`{"e":"y"}`)},
  // body length only diff via padding spaces JSON?
  // 403 empty body, 404 empty body
  {exAK("GET","https://h/orders/1",403,""),exAK("GET","https://h/orders/2",404,"")},
  // identity redacted grouping etc
 }
 for i,c:=range cases{ r:=Analyze(c); for _,a:=range r{ fmt.Printf("case %d verdict=%s statusSplit=%v bodySplit=%v cross=%v tmpl=%q host=%q bodies403=%q bodies404=%q detail=%s\n",i,a.Verdict,a.StatusSplit,a.BodySplit,a.CrossClassSplit,a.Template,a.Host,a.Bodies403,a.Bodies404,a.Detail()) } }
 fmt.Println("tmpl enc",EndpointTemplate("GET","https://h/orders%2F1"),EndpointTemplate("GET","https://h/orders/1.json"),EndpointTemplate("GET","https://h/orders/1.5"),EndpointTemplate("GET","https://h/v1.2/orders/1"))
}
