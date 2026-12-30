// Generates disposable credentials for the loopback integration test only.
package main
import (
 "encoding/json"
 "os"
 "github.com/mhsanaei/3x-ui/v3/internal/iranpro/bondsetup"
)
func main(){
 c,l,e:=bondsetup.Build(`{"inbounds":[],"outbounds":[{"tag":"fixture-deny","protocol":"blackhole"}],"routing":{"rules":[]}}`,"bond.example.test",[2]int{80,8080})
 if e!=nil{panic(e)}
 if e=json.NewEncoder(os.Stdout).Encode(map[string]any{"config":json.RawMessage(c),"links":l});e!=nil{panic(e)}
}
