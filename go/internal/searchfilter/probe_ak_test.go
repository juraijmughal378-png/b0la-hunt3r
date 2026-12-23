package searchfilter
import ("fmt";"testing";"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models")
func TestProbeAK(t *testing.T){
 cases:=[]models.Exchange{
  {Method:"GET",URL:"https://a/search?filter[a][b][c]=1",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://b/search?filter[a][b][c]=1",Status:200,IdentityLabel:"bob"},
  {Method:"GET",URL:"https://a/items?sort=",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/items?q=",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/search?filter[owner_id]=123&filter[tenant_id]=9",Status:200,IdentityLabel:"alice"},
  {Method:"POST",URL:"https://a/search?filter[a][b][c]=1",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/search?filter=%7B%22a%22%3A%7B%22b%22%3A%7B%22c%22%3A1%7D%7D%7D",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/search?q[x]=*",Status:200,IdentityLabel:"alice"},
  {Method:"GET",URL:"https://a/search?filter[a]=1&filter[b]=2&filter[c]=3&filter[d]=4&where[e]=5",Status:200,IdentityLabel:"alice"},
 }
 for i,c:=range cases{ r:=Analyze([]models.Exchange{c}); fmt.Printf("case %d",i); for _,e:=range r{ fmt.Printf(" [%s %s param=%q depth=%d filters=%d]",e.Verdict,e.Template,e.Param,e.MaxDepth,e.MaxFilters) }; fmt.Println() }
 r:=Analyze(cases[:2]); for _,e:=range r{ fmt.Printf("crosshost %s hits=%d ids=%v\n",e.Verdict,e.Hits,e.Identities) }
}
func TestProbeAK2(t *testing.T){
 for _,u:=range []string{
  "https://a/search/wallet=alice123?q=x",
  "https://a/search/user:alice123?q=x",
  "https://a/search/token:abc123def456?q=x",
  "https://a/search/alice@example.com?q=x",
  "https://a/search?sort=%20",
  "https://a/search?filter[a]=1&filter[A]=2&filter[b]=3&filter[B]=4&filter[c]=5",
 }{
  r:=Analyze([]models.Exchange{{Method:"GET",URL:u,Status:200,IdentityLabel:"alice"}})
  fmt.Printf("u=%s",u); for _,e:=range r{ fmt.Printf(" [%s %s param=%q filters=%d]",e.Verdict,e.Template,e.Param,e.MaxFilters) }; fmt.Println()
 }
}
