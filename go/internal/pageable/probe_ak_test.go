package pageable
import ("fmt";"strings";"testing";"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models")
func TestProbeAK(t *testing.T){
 list:="["+strings.Repeat("{\"id\":1},",10)+"{\"id\":2}]"
 cases:=[]models.Exchange{
  {Method:"GET",URL:"https://a/items?limit=100000",Status:200,IdentityLabel:"ghp_1234567890abcdefghij"},
  {Method:"GET",URL:"https://b/items?limit=100000",Status:200,IdentityLabel:"bob"},
  {Method:"GET",URL:"https://a/items?limit=100000;page=1",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?limit=1e3",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?limit=1000.0",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?page[size]=100000",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?limit[]=100000",Status:200,IdentityLabel:"alice"},
  {Method:"G\u200bET",URL:"https://a/items?limit=100000",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?limit=100000\n",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?limit=abc",Status:200,IdentityLabel:"alice",ResponseBody:list},
  {Method:"GET",URL:"https://a/items?pageToken=abc123",Status:200,IdentityLabel:"alice",ResponseBody:list},
  {Method:"GET",URL:"https://a/items?limit=0",Status:200,IdentityLabel:"alice",ResponseBody:list},
  {Method:"GET",URL:"https://a/items?offset=9999&page=100",Status:200,IdentityLabel:"alice"},
 }
 for i,c:=range cases{ r:=Analyze([]models.Exchange{c}); fmt.Printf("case %d entries=%d",i,len(r)); for _,e:=range r{ fmt.Printf(" [%s %s param=%q maxPage=%d maxOff=%d ids=%q detail=%s]",e.Verdict,e.Template,e.Param,e.MaxPageSize,e.MaxOffset,e.Identities,e.Detail()) }; fmt.Println() }
 r:=Analyze(cases[:2]); fmt.Printf("crosshost merged entries=%d hits=%v ids=%v\n",len(r),r[0].Hits,r[0].Identities)
}
