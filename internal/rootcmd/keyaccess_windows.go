package rootcmd

// keyAccess on Windows, where the release ships ctrlz-root.exe too: there is no mode, and the file takes the access list of
// its folder. Saying "mode 0600" there would tell the owner a root key is protected when nothing protects it.
func keyAccess(string) string {
	return "Windows sets no mode on it: keep it in a folder only you can read"
}
