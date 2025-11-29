This code is a betta-version of realizing algorithm IKEv1

Files:

1) gen.go
2) crack.go
3) 1aa4_md5.txt
4) 1aa4_sha1.txt


Compilation example:
```
go build -o crack.exe crack.go
```

Order of IKE data in files
Ni Nr Gx Gy Ci Cr SAi IDi Hash (delimetr "*")


gen.go
Give ability to generate hash with choosen algorithm

Examples of compiling:
```
.\gen.exe -m md5 -p 1aa4 -o 1aa4_md5.txt
.\gen.exe -m sha1 -p 1aa4 -o 1aa4_sha1.txt
```

flags:
m - choosen algorithm
p - password u need to encrypt
o - output (optional flag)

Example of output
```
58654bbd8a644d7a10afc3d2a1aadc0677e0e052148293d3abd69ca5b31a185c*40afd65a7eebf2d34c9d19733c2aaf8f0641b288231b81c819f794436ada0619*ffd2cc761286953d62eefd04caf9e54eeb0848106934fbd416f6d802b5c8d37df45d7aaef80a273ae212268cf6fbaa4f16845fadaddc487da4e91cc1c04e612ef3e813216977d9408d9c8f1f48ccc77b054f1a102ac81ba0808f4ae9627fc4bcb86e88740cdf9d03128ba960ec49c7d32f3f12e661adc2623df360b865de2565*02b13e83db2360f59ca65583020ef5a408fe7e1977401709966149d3950c387983a1f649153107e8559140a3f7f2ed534bcdc51d0c8bd59a1e916e20ce99c82767150a8c0aba8451c724596fe8bdefff69f4656b9a5b8374b8bfc6efbf8ab099c0db37828636d47be4f882b89415ce485016618a0c47a394be1072fd661c89de*6b3e374c528ba1c27c088bcb22255907*17c67b046d460784e48699d9d012056b*f1248da2c76dbe9d512a131911bf9e89*ef59c8f2f12bdd4ddf50d44076afa44d*ed7113f01fc285428bdd6866858c300f3dff10ec
```
P.S (u can try to get a password from this code, answer would wait u in the end)

crack.go
Suggest an abillity to decrypt given file

Examples of compiling:
```
.\crack -m dlld .\1aa4_md5.txt
.\crack -m dlld .\1aa4_sha1.txt
```

flags:
m - mask to brute (a - all symbols, d - numbers, l - capital letters, u - letters)

You should see the picture like this 

```
Hash type: SHA1
Mask: dddddddd
Total combinations: 100000000
Starting...

Progress: 9.52% | Tried: 9519612/100000000 | Speed: 1903789 pwd/s 
```

Push star if u like this code <3
Answer was already before: 1aa4
