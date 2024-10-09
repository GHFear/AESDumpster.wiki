# Is AES terrible?
* NO, it is good for back-end encryption of data where the user never has access to the computers memory or files.
* YES, it is terrible for front-end applications where the end user has access to the executable and memory.

# AES for front-end
* Can you really not use AES safely in your front-end application? <br>
You can make it SAFER, but is it really worth it? <br>
My philosophy is that data that is sent to the front-end should NEVER be so sensitive that that you need to encrypt it anyway. <br>
You would be better off keeping those things on the back-end.