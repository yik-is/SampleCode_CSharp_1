/**
 * @name 查找 System.Security.Cryptography 命名空间中的所有方法调用
 * @description 检测项目中所有对加密相关方法的调用，包括实例方法、静态方法和构造函数。
 * @kind problem
 * @id cs/all-crypto
 */

import csharp

// 目标命名空间
predicate isCryptoType(RefType t) {
  exists(Namespace ns | ns = t.getNamespace() | ns.getFullName() = "System.Security.Cryptography") and
  t.getName() in [
    "Aes", "AesGcm", "DES", "TripleDES", "RC2",
    "RSA", "DSA", "ECDsa", "ECDiffieHellman",
    "HashAlgorithm", "SHA256", "SHA512",
    "HMAC", "HMACSHA256",
    "Rfc2898DeriveBytes", "RandomNumberGenerator"
  ]
}

string getUsageFromMethod(Method m) {
  
    if m.getName().matches("%Encrypt%") then result = "Encryption"
    else if m.getName().matches("%Decrypt%") then result = "Decryption"
    else if m.getName().matches("%ComputeHash%") then result = "Hashing"
    else if m.getName().matches("%Sign%") then result = "Signing"
    else if m.getName().matches("%Verify%") then result = "Verification"
    else if m.getName().matches("%DeriveKey%|%GetBytes%") then result = "KeyDerivation"
    else if m.getName().matches("%Fill%") then result = "RandomGeneration"
    else result = "Unknown"
  
}


// 获取静态只读字段的初始化整数值
int getStaticReadonlyFieldValue(Field f) {
  exists(Expr init | init = f.getInitializer() and init instanceof IntegerLiteral |
    result = init.(IntegerLiteral).getValue().toInt()
  )
}

// 从表达式提取整数值（整数常量或静态只读字段）
int getIntValueFromExpr(Expr e) {
  e instanceof IntegerLiteral and result = e.(IntegerLiteral).getValue().toInt()
  or
  exists(VariableAccess va, Field f |
    va = e and f = va.getTarget() and f.isStatic() and f.isReadOnly() and
    result = getStaticReadonlyFieldValue(f)
  )
}



// 从变量定义点获取数组长度
int getKeyLengthFromVariable(ObjectCreation oc) {
  oc.getType() instanceof ArrayType and
  exists(Expr size | size = oc.getChild(1) and
    if exists(getIntValueFromExpr(size))
    then result = getIntValueFromExpr(size) 
    else result = -1 
  )
}



int getKeysize(MethodCall call) {
	exists(Expr arg |
		call.getTarget().getName() = "Create" and
		arg = call.getArgument(0) and
		result = getIntValueFromExpr(arg)
	)
	or
	exists(Assignment assign, PropertyAccess pa |
		pa = assign.(Assignment).getChild(0) and
		pa.getTarget().getName() = "KeySize" and
		call.getTarget().getDeclaringType().getName() = pa.getQualifier().(VariableAccess).getTarget().getType().getName() and
		call.getLocation().getEndLine() = pa.getQualifier().(VariableAccess).getTarget().getLocation().getEndLine() and
		result = getIntValueFromExpr(assign.getChild(1))
	)
	or
	exists(Expr arg, Variable v , ObjectCreation oc|
		call.getTarget().getName() = "Fill" and
		call.getTarget().getDeclaringType().getName() = "RandomNumberGenerator" and
		arg = call.getArgument(0) and
		arg instanceof VariableAccess and
		v = arg.(VariableAccess).getTarget() and
		 // 获取变量的初始化表达式（即 new byte[...]）
		oc = v.getInitializer() and
		oc instanceof ObjectCreation and
		result = getKeyLengthFromVariable(oc)
	)
	//or
	//result = 0
	
}


// 方法调用（实例或静态）
from MethodCall call, Method m, string alg, string usage, int keySize 
where m = call.getTarget() and
      isCryptoType(m.getDeclaringType())
	  and
	  m.getDeclaringType().getName() = alg
	  and
	  usage = getUsageFromMethod(m)
	  and
	  if exists(getKeysize(call))
	  then keySize = getKeysize(call)
	  else keySize = 0
 
select call, "{\"alg\":\"" + alg + "\", \"usage\":\"" + m.getName() + "\", \"keySize\": " + keySize + "}"






