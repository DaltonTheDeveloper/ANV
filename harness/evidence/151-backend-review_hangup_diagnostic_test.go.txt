package guard
import("strings";"testing")
func TestReviewHangupDiagnostic(t *testing.T){
 phase:="Podman owner terminal restoration/closure"
 e:=&PodmanWorkRefusal{Transaction:strings.Repeat("a",32),cause:workRefused(phase)}
 t.Log(e.Error())
 if strings.Contains(e.Error(),phase){t.Fatal("untyped phase unexpectedly printed")}
}
