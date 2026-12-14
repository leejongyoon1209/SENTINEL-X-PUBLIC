package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;
import org.springframework.stereotype.Component;

@Component
public final class SqlNormalizer {
    public static final String VERSION="sql-normalization-v2.0.0";
    public Result normalize(String sql){
        if(sql==null||sql.isBlank())return Result.failed("OTHER");
        try{
            String normalized=scan(sql);
            if(normalized.isBlank())return Result.failed("OTHER");
            String operation=operation(normalized);
            byte[] bytes=(VERSION+'\n'+normalized).getBytes(StandardCharsets.UTF_8);
            String fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            return new Result(operation,"NORMALIZED",VERSION,fingerprint);
        }catch(RuntimeException|java.security.NoSuchAlgorithmException exception){return Result.failed("OTHER");}
    }
    private static String scan(String sql){
        StringBuilder out=new StringBuilder();int i=0;boolean space=false;
        while(i<sql.length()){
            char c=sql.charAt(i);
            if(Character.isWhitespace(c)){space=true;i++;continue;}
            if(c=='-'&&i+1<sql.length()&&sql.charAt(i+1)=='-'){i+=2;while(i<sql.length()&&sql.charAt(i)!='\n'&&sql.charAt(i)!='\r')i++;space=true;continue;}
            if(c=='/'&&i+1<sql.length()&&sql.charAt(i+1)=='*'){int end=sql.indexOf("*/",i+2);if(end<0)throw new IllegalArgumentException("unterminated comment");i=end+2;space=true;continue;}
            if(space&&out.length()>0&&!isPunctuation(out.charAt(out.length()-1))&&!isPunctuation(c))out.append(' ');space=false;
            if((c=='x'||c=='X'||c=='b'||c=='B')&&i+1<sql.length()&&sql.charAt(i+1)=='\''){i=consumeQuoted(sql,i+1,'\'');token(out,"?binary");continue;}
            if(c=='\''){i=consumeQuoted(sql,i,'\'');String prior=lastWord(out);token(out,prior.equals("date")||prior.equals("time")||prior.equals("timestamp")||prior.equals("interval")?"?temporal":"?s");continue;}
            if(c=='\"'){int start=i;i=consumeQuoted(sql,i,'\"');token(out,sql.substring(start,i).toLowerCase(Locale.ROOT));continue;}
            if(c=='?'){token(out,"?p");i++;continue;}
            if(c=='$'&&i+1<sql.length()&&Character.isDigit(sql.charAt(i+1))){i+=2;while(i<sql.length()&&Character.isDigit(sql.charAt(i)))i++;token(out,"?p");continue;}
            if(c=='$'&&i+1<sql.length()&&sql.charAt(i+1)=='$'){int end=sql.indexOf("$$",i+2);if(end<0)throw new IllegalArgumentException("unterminated dialect literal");i=end+2;token(out,"?s");continue;}
            if(c=='0'&&i+2<sql.length()&&(sql.charAt(i+1)=='x'||sql.charAt(i+1)=='X')){i+=2;while(i<sql.length()&&Character.digit(sql.charAt(i),16)>=0)i++;token(out,"?binary");continue;}
            if(Character.isDigit(c)||(c=='.'&&i+1<sql.length()&&Character.isDigit(sql.charAt(i+1)))){i=consumeNumber(sql,i);token(out,"?n");continue;}
            if(Character.isLetter(c)||c=='_'){
                int start=i++;while(i<sql.length()&&(Character.isLetterOrDigit(sql.charAt(i))||sql.charAt(i)=='_'||sql.charAt(i)=='$'))i++;
                String word=sql.substring(start,i).toLowerCase(Locale.ROOT);
                if(word.equals("null"))word="?null";else if(word.equals("true")||word.equals("false"))word="?bool";
                token(out,word);continue;
            }
            if(c==';'&&onlyWhitespaceOrComments(sql,i+1)){i++;continue;}
            out.append(Character.toLowerCase(c));i++;
        }
        return out.toString().trim().replaceAll(" +"," ");
    }
    private static int consumeQuoted(String sql,int start,char quote){int i=start+1;while(i<sql.length()){if(sql.charAt(i)==quote){if(i+1<sql.length()&&sql.charAt(i+1)==quote){i+=2;continue;}return i+1;}i++;}throw new IllegalArgumentException("unterminated literal");}
    private static int consumeNumber(String sql,int start){int i=start;if(i<sql.length()&&sql.charAt(i)=='.')i++;while(i<sql.length()&&Character.isDigit(sql.charAt(i)))i++;if(i<sql.length()&&sql.charAt(i)=='.'){i++;while(i<sql.length()&&Character.isDigit(sql.charAt(i)))i++;}if(i<sql.length()&&(sql.charAt(i)=='e'||sql.charAt(i)=='E')){i++;if(i<sql.length()&&(sql.charAt(i)=='+'||sql.charAt(i)=='-'))i++;while(i<sql.length()&&Character.isDigit(sql.charAt(i)))i++;}return i;}
    private static boolean onlyWhitespaceOrComments(String sql,int from){for(int i=from;i<sql.length();i++)if(!Character.isWhitespace(sql.charAt(i)))return false;return true;}
    private static boolean isPunctuation(char c){return ",().;=<>+-*/".indexOf(c)>=0;}
    private static String lastWord(StringBuilder out){int end=out.length();while(end>0&&out.charAt(end-1)==' ')end--;int start=end;while(start>0&&Character.isLetter(out.charAt(start-1)))start--;return out.substring(start,end);}
    private static void token(StringBuilder out,String token){if(out.length()>0&&!isPunctuation(out.charAt(out.length()-1))&&!isPunctuation(token.charAt(0)))out.append(' ');out.append(token);}
    private static String operation(String normalized){String first=normalized.split("[ (]",2)[0];return switch(first){case "select","with"->"SELECT";case "insert"->"INSERT";case "update"->"UPDATE";case "delete"->"DELETE";default->"OTHER";};}
    public record Result(String operation,String status,String version,String fingerprint){static Result failed(String operation){return new Result(operation,"FAILED",null,null);}}
}
