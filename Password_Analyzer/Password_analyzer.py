#Function to calculate the size of the character set used in the password
def calculate_charset_size(password): 
    charset_size = 0 
    if any(c.islower() for c in password): 
        charset_size += 26 
    if any(c.isupper() for c in password): 
        charset_size += 26 
    if any(c.isdigit() for c in password): 
        charset_size += 10 
    if any(not c.isalnum() for c in password): 
        charset_size += 32 
    return charset_size

#Function to calculate the entropy of the password based on its length and character set size
def calculate_entropy(password): 
    charset_size = calculate_charset_size(password)
    length = len(password)
    if charset_size == 0: 
        return 0
    entropy = length * (charset_size.bit_length() - 1)
    return entropy

#Function to analyze the strength of the password based on its length and entropy
def analyze_strength(password):
    length = len(password)
    entropy = calculate_entropy(password)
    if length < 8 or entropy < 28:
        return "Weak"
    elif length < 12 or entropy < 36:
        return "Moderate"
    else:
        return "Strong"   

#Function to check if the password is commonly used or has been compromised in data breaches
if __name__ == "__main__":
    password = input("Enter a password to analyze: ")
    strength = analyze_strength(password)
    print(f"Password Strength: {strength}")
    score = 0 
    checks = {}

    #Different password strength checks and suggestions for improvement based on the results of those checks
    suggestion = []
    if len(password) >= 8:
        score += 1 
        checks["Length"] = "Pass"
    else:
        checks["Length"] = "Fail"
        suggestion.append("Use at least 8 characters.")
    if any(c.islower() for c in password):
        score += 1 
        checks["Lowercase"] = "Pass" 
    else:
        checks["Lowercase"] = "Fail"
        suggestion.append("Include lowercase letters.")
    if any(c.isupper() for c in password):
        score += 1 
        checks["Uppercase"] = "Pass"
    else:
        checks["Uppercase"] = "Fail"
        suggestion.append("Include uppercase letters.")
    if any(c.isdigit() for c in password):
        score += 1 
        checks["Digits"] = "Pass"
    else:
        checks["Digits"] = "Fail"
        suggestion.append("Include digits.")
    if any(not c.isalnum() for c in password):  
        score += 1 
        checks["Special Characters"] = "Pass"
    else:
        checks["Special Characters"] = "Fail"
        suggestion.append("Include special characters.")        
    print(f"Password Score: {score}/5")
    print("Checks:")   
    for check, result in checks.items():
        print(f" - {check}: {result}")